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

// MaxDepth is how many steps up the chain of mount namespaces are followed.
// Keep in sync with GADGET_NESTED_MAX_DEPTH in include/gadget/mntns_filter.h.
const MaxDepth = 4

// MapSpec is the spec of the map of the tracker: mount namespace id -> id of
// the mount namespace it was created from. It must stay compatible with
// gadget_nested_mntns_map in include/gadget/mntns_filter.h, or the eBPF
// operator does not replace the map of a gadget with the one of the tracker.
var MapSpec = ebpf.MapSpec{
	Type:       ebpf.Hash,
	KeySize:    8,
	ValueSize:  8,
	MaxEntries: 16384,
}

type tracker struct {
	objs  nestedmntnsObjects
	links []link.Link
}

func (t *tracker) close() {
	for _, l := range t.links {
		gadgets.CloseLink(l)
	}
	t.objs.Close()
}

var (
	mu      sync.RWMutex
	current *tracker
)

func hostMntns() (uint64, error) {
	var st syscall.Stat_t
	path := filepath.Join(host.HostProcFs, "1", "ns", "mnt")
	if err := syscall.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("reading the mount namespace of the host from %s: %w", path, err)
	}
	return st.Ino, nil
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

	spec, err := loadNestedmntns()
	if err != nil {
		return fmt.Errorf("loading the eBPF spec: %w", err)
	}
	if err := spec.Variables["host_mntns"].Set(hostNs); err != nil {
		return fmt.Errorf("setting the host mount namespace: %w", err)
	}

	t := &tracker{}
	opts := ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: btfgen.GetBTFSpec()},
	}
	if err := spec.LoadAndAssign(&t.objs, &opts); err != nil {
		return fmt.Errorf("loading the eBPF programs: %w", err)
	}

	attach := func(l link.Link, err error) error {
		if err != nil {
			return err
		}
		t.links = append(t.links, l)
		return nil
	}
	err = errors.Join(
		attach(link.Kprobe("copy_mnt_ns", t.objs.IgMntnsCopyE, nil)),
		attach(link.Kretprobe("copy_mnt_ns", t.objs.IgMntnsCopyX, nil)),
		// Without it, entries would stay when a namespace is freed, and its
		// id is soon given to another namespace.
		attach(link.Kprobe("free_mnt_ns", t.objs.IgMntnsFree, nil)),
	)
	if err != nil {
		t.close()
		return fmt.Errorf("attaching to the kernel: %w", err)
	}

	// The namespaces that exist already. The programs are attached first,
	// and what they record is not overwritten: it is exact, the scan is a
	// guess.
	for mntns, parent := range edgesFromProcs(readProcs(host.HostProcFs), hostNs) {
		t.objs.GadgetNestedMntnsMap.Update(mntns, parent, ebpf.UpdateNoExist)
	}

	current = t
	return nil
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
	return current.objs.GadgetNestedMntnsMap
}

// Parent returns the mount namespace that mntns was created from. It returns
// false for a namespace created from the mount namespace of the host, and when
// the tracker does not run.
func Parent(mntns uint64) (uint64, bool) {
	mu.RLock()
	defer mu.RUnlock()

	if current == nil {
		return 0, false
	}
	var parent uint64
	if err := current.objs.GadgetNestedMntnsMap.Lookup(mntns, &parent); err != nil {
		return 0, false
	}
	return parent, true
}

func resolve(mntns uint64, parent func(uint64) (uint64, bool), known func(uint64) bool) (uint64, bool) {
	for i := 0; i < MaxDepth; i++ {
		next, ok := parent(mntns)
		if !ok {
			return 0, false
		}
		if known(next) {
			return next, true
		}
		mntns = next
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

// Resolve follows the chain of mount namespaces from mntns upwards, MaxDepth
// steps at most, and returns the first ancestor for which known returns true.
// mntns itself is not tried.
func Resolve(mntns uint64, known func(uint64) bool) (uint64, bool) {
	return resolve(mntns, Parent, known)
}

// ForgetBelow deletes the entries of the mount namespaces that were created,
// directly or not, from mntns. To call when the container of mntns is gone:
// its id can be given to another namespace.
func ForgetBelow(mntns uint64) {
	mu.RLock()
	defer mu.RUnlock()

	if current == nil {
		return
	}
	m := current.objs.GadgetNestedMntnsMap

	edges := make(map[uint64]uint64)
	var key, value uint64
	iter := m.Iterate()
	for iter.Next(&key, &value) {
		edges[key] = value
	}
	// An iteration that was interrupted misses entries. They go when their
	// namespace is freed.

	parent := func(k uint64) (uint64, bool) {
		p, ok := edges[k]
		return p, ok
	}
	isRoot := func(k uint64) bool { return k == mntns }
	for key := range edges {
		if _, ok := resolve(key, parent, isRoot); ok {
			m.Delete(key)
		}
	}
}
