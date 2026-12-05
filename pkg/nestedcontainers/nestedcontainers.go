// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package nestedcontainers tracks which mount namespace each mount namespace
// was created from. A container started inside a container (Docker-in-Docker,
// an image build step) gets a mount namespace that was created from the mount
// namespace of the outer container. Gadgets use this to keep the events of
// nested containers, and the container collection to attribute them to the
// outer container.
//
// See docs/features/nested-containers.md.
package nestedcontainers

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	log "github.com/sirupsen/logrus"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/btfgen"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target $TARGET -cc clang -cflags ${CFLAGS} nestedmntns ./bpf/nested-mntns.bpf.c -- -I./bpf/

// MaxDepth is how many ancestors of a mount namespace are remembered. Keep in
// sync with GADGET_NESTED_MAX_DEPTH in include/gadget/mntns_filter.h.
const MaxDepth = 4

// Entry is what the tracker knows about a mount namespace: the value of its
// map. The layout is the one of struct nested_entry in the eBPF program.
type Entry struct {
	// Gen tells the mount namespaces that had the same id apart: ids are
	// reused, and every entry gets a new generation.
	Gen uint64
	// Freed is not 0 once the namespace is freed. The entry stays, for the
	// events that are read after that, until the id is given to a new
	// namespace or the map is full.
	Freed uint64
	// Ancestors are the mount namespaces this one was created from, the
	// nearest first, 0 after the last. A namespace created from the mount
	// namespace of the host has none.
	Ancestors [MaxDepth]uint64
	// AncestorGens[i] is the generation Ancestors[i] had when this
	// namespace was created. The ancestor counts only while its entry
	// still has that generation.
	AncestorGens [MaxDepth]uint64
}

// MapSpec is the spec of the map of the tracker: mount namespace id -> Entry.
// It must stay compatible with gadget_nested_mntns_map in
// include/gadget/mntns_filter.h, or the eBPF operator does not replace the
// map of a gadget with the one of the tracker.
var MapSpec = ebpf.MapSpec{
	Type:       ebpf.LRUHash,
	KeySize:    8,
	ValueSize:  2*8 + 2*8*MaxDepth,
	MaxEntries: 16384,
}

// How the tracker is attached to copy_mnt_ns, see Mode.
const (
	ModeFexit  = "fexit"
	ModeKprobe = "kprobe"
)

// scanGenBase is the first generation given by the scan. The eBPF programs
// count from 1.
const scanGenBase = uint64(1) << 63

type tracker struct {
	coll   *ebpf.Collection
	nested *ebpf.Map
	links  []link.Link
	mode   string
	hostNs uint64
}

func (t *tracker) close() {
	for _, l := range t.links {
		gadgets.CloseLink(l)
	}
	if t.coll != nil {
		t.coll.Close()
	}
}

func (t *tracker) lookup(mntns uint64) (Entry, bool) {
	var e Entry
	if err := t.nested.Lookup(mntns, &e); err != nil {
		return Entry{}, false
	}
	return e, true
}

var (
	mu      sync.RWMutex
	current *tracker

	// forceKprobe makes Start skip fexit. For tests.
	forceKprobe bool
)

func hostMntns() (uint64, error) {
	var st syscall.Stat_t
	path := filepath.Join(host.HostProcFs, "1", "ns", "mnt")
	if err := syscall.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("reading the mount namespace of the host from %s: %w", path, err)
	}
	return st.Ino, nil
}

// The programs of each mode. ig_mntns_free is in both.
var modePrograms = map[string][]string{
	ModeFexit:  {"ig_mntns_copy_fx"},
	ModeKprobe: {"ig_mntns_copy_e", "ig_mntns_copy_x"},
}

// load loads the programs of one mode and attaches them.
func load(mode string, hostNs uint64) (*tracker, error) {
	spec, err := loadNestedmntns()
	if err != nil {
		return nil, fmt.Errorf("loading the eBPF spec: %w", err)
	}
	if err := spec.Variables["host_mntns"].Set(hostNs); err != nil {
		return nil, fmt.Errorf("setting the host mount namespace: %w", err)
	}
	for other, names := range modePrograms {
		if other == mode {
			continue
		}
		for _, name := range names {
			delete(spec.Programs, name)
		}
	}

	opts := ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: btfgen.GetBTFSpec()},
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		return nil, fmt.Errorf("loading the eBPF programs: %w", err)
	}
	t := &tracker{
		coll:   coll,
		nested: coll.Maps[gadgets.NestedMntNsMapName],
		mode:   mode,
		hostNs: hostNs,
	}

	attach := func(l link.Link, err error) error {
		if err != nil {
			return err
		}
		t.links = append(t.links, l)
		return nil
	}
	switch mode {
	case ModeFexit:
		err = attach(link.AttachTracing(link.TracingOptions{Program: coll.Programs["ig_mntns_copy_fx"]}))
	default:
		err = errors.Join(
			attach(link.Kprobe("copy_mnt_ns", coll.Programs["ig_mntns_copy_e"], nil)),
			attach(link.Kretprobe("copy_mnt_ns", coll.Programs["ig_mntns_copy_x"], nil)),
		)
	}
	// Without it, entries would stay when a namespace is freed, and its id
	// is soon given to another namespace.
	err = errors.Join(err, attach(link.Kprobe("free_mnt_ns", coll.Programs["ig_mntns_free"], nil)))
	if err != nil {
		t.close()
		return nil, fmt.Errorf("attaching to the kernel: %w", err)
	}
	return t, nil
}

// Start loads the tracker, once for the process. Calling it again does
// nothing. It needs the host PID namespace: the mount namespace of the host is
// read from process 1.
//
// When it returns an error nothing is loaded, and gadgets filter by the mount
// namespaces of the known containers only.
func Start() error {
	mu.Lock()
	defer mu.Unlock()

	if current != nil {
		return nil
	}

	hostNs, err := hostMntns()
	if err != nil {
		return err
	}

	var t *tracker
	var fexitErr error
	if !forceKprobe {
		t, fexitErr = load(ModeFexit, hostNs)
	}
	if t == nil {
		// fexit needs a kernel with BTF and trampolines for the
		// architecture.
		t, err = load(ModeKprobe, hostNs)
		if err != nil {
			return errors.Join(fexitErr, err)
		}
	}

	t.scan(readProcs(host.HostProcFs))

	current = t
	return nil
}

// scan adds the namespaces that exist already. The programs are attached
// first, and what they record is not overwritten: it is exact, the scan is a
// guess.
func (t *tracker) scan(procs map[int]procInfo) {
	order, ancestors := ancestorsFromEdges(edgesFromProcs(procs, t.hostNs))
	gen := scanGenBase
	for _, mntns := range order {
		gen++
		e := Entry{Gen: gen}
		complete := true
		for i, ancestor := range ancestors[mntns] {
			// Its entry was written before, by this loop or by a program.
			a, ok := t.lookup(ancestor)
			if !ok {
				complete = false
				break
			}
			e.Ancestors[i] = ancestor
			e.AncestorGens[i] = a.Gen
		}
		if complete {
			t.nested.Update(mntns, e, ebpf.UpdateNoExist)
		}
	}
}

// Stop unloads the tracker. Gadgets that got its map keep it, with the
// entries it has, until they end.
func Stop() {
	mu.Lock()
	defer mu.Unlock()

	if current != nil {
		current.close()
		current = nil
	}
}

// Map returns the map of the tracker (see MapSpec), or nil when the tracker
// does not run. The map is owned by the tracker.
func Map() *ebpf.Map {
	mu.RLock()
	defer mu.RUnlock()

	if current == nil {
		return nil
	}
	return current.nested
}

// Mode returns how the running tracker is attached to copy_mnt_ns: ModeFexit
// or ModeKprobe. It returns "" when the tracker does not run.
func Mode() string {
	mu.RLock()
	defer mu.RUnlock()

	if current == nil {
		return ""
	}
	return current.mode
}

// Lookup returns the entry of a mount namespace. The mount namespace of the
// host has none, and no namespace has one when the tracker does not run.
func Lookup(mntns uint64) (Entry, bool) {
	mu.RLock()
	defer mu.RUnlock()

	if current == nil {
		return Entry{}, false
	}
	return current.lookup(mntns)
}

func resolve(mntns uint64, lookup func(uint64) (Entry, bool), known func(uint64) bool) (uint64, bool) {
	e, ok := lookup(mntns)
	if !ok {
		return 0, false
	}
	for i, ancestor := range e.Ancestors {
		if ancestor == 0 {
			break
		}
		if !known(ancestor) {
			continue
		}
		// The id can belong to another mount namespace by now.
		if a, ok := lookup(ancestor); ok && a.Gen == e.AncestorGens[i] {
			return ancestor, true
		}
	}
	return 0, false
}

// start is Start. Tests replace it.
var start = Start

// StartOrWarn starts the tracker for an operator whose option asks for nested
// containers. A tracker that cannot start (a kernel function that cannot be
// probed, for example) must not stop the gadgets: it logs one warning and
// returns false, and the gadgets filter as without the option. The caller
// calls Stop when it returns true.
func StartOrWarn() bool {
	if err := start(); err != nil {
		log.Warnf("nested containers: the option is off, events of nested containers are not shown: %v", err)
		return false
	}
	return true
}

// VarSetter is the part of a gadget context that SetFilterVars needs.
type VarSetter interface {
	SetVar(name string, value any)
}

// SetFilterVars gives the map of the tracker to a gadget and turns on its
// filter for nested mount namespaces. It does nothing when the tracker does
// not run, so the gadget then filters as if the option did not exist. To call
// where the mount namespace filter of the gadget is set.
func SetFilterVars(vars VarSetter) {
	m := Map()
	if m == nil {
		return
	}
	vars.SetVar(gadgets.NestedMntNsMapName, m)
	vars.SetVar(gadgets.FilterNestedName, true)
}

// Resolve returns the nearest ancestor of the mount namespace mntns for which
// known returns true: the namespace it was created from, directly or through
// other namespaces. mntns itself is not tried. An ancestor whose id was given
// to another mount namespace since is not returned.
func Resolve(mntns uint64, known func(uint64) bool) (uint64, bool) {
	mu.RLock()
	defer mu.RUnlock()

	// Most events that reach this are of the host.
	if current == nil || mntns == current.hostNs {
		return 0, false
	}
	return resolve(mntns, current.lookup, known)
}
