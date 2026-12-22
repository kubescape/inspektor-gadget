// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
	"oras.land/oras-go/v2/content/oci"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/common/rootbarrier"
	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	apihelpers "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api-helpers"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
)

// Root anchor kernel tests: docker containers with the DEFAULT
// capabilities (CAP_SYS_CHROOT included) and the default seccomp profile,
// bound through the product node (StartNode over the product image,
// WithSharedNodeHost), Strict and Audit. They need root, BPF LSM, docker and
// the helper image built from gadgets/enforce_exec/test/anchor-root (see its
// README). The cases:
//
//   K2       TestAnchorRootRaceAttached: an init that toggles its root
//            (chroot into a tmpfs or a directory of it, and back) from
//            before Bind is never adopted on the fake root
//   K3-K8    TestAnchorRootPostAttached: after adoption, from a child of
//            the adopted init, Strict and Audit: chroot (+exec),
//            pivot_root, unshare, mount, setns into another mount
//            namespace, clone with new namespaces
//   K9       the same chroot and unshare through the i386 compat entry
//            (/h/k32; NOT-RUN without it)
//   K13      prctl(PR_SET_MM_EXE_FILE) (K10-K12 are not used)
//   userns   TestAnchorRootUserNSAttached: an init outside the host user
//            namespace is refused, controls adopt, races are tallied
//
// Environment:
//
//   IG_SHARED_PRODUCT_LAYOUT, IG_SHARED_PRODUCT_IMAGE, IG_SHARED_PRODUCT_OBJECT,
//   IG_SHARED_PRODUCT_OBJECT_SHA256, IG_SHARED_PRODUCT_PROFILE
//                     as for TestSharedProductNodeReadyAttached
//   IG_ANCHOR_ROOT_IMAGE
//                     the local docker image (make enforce-exec-anchor-root-image):
//                     busybox at /bin/busybox with its applets, the helper
//                     at /h/k, optionally /h/k32 (i386)
//   IG_ANCHOR_ROOT_BINDS
//                     K2 binds per class (default 500)
//   IG_ANCHOR_ROOT_HOST_HELPER
//                     optional, K2 only: the helper's path inside the image
//                     (/h/k), run with nsenter -m from the host to report the
//                     adopted roots' mount stack depth
//
// The cases name the root refusal and the per-binding count by string and
// reflection only, so they also build against objects without the root
// rule, where they report the gap instead of failing on a missing field.

const anchorRootRefusalReason = "AdoptionRootNotNamespaceRoot"

type anchorRootEnv struct {
	t     *testing.T
	ctx   context.Context
	node  *NodeEnforcer
	gc    func() *gadgetcontext.GadgetContext
	image string
	ev    *anchorRootVerdicts
}

func anchorRootStart(t *testing.T) *anchorRootEnv {
	t.Helper()
	layout, image, profile := sharedProductAttachedEnv(t)
	dockerImage := os.Getenv("IG_ANCHOR_ROOT_IMAGE")
	if dockerImage == "" {
		t.Skip("set IG_ANCHOR_ROOT_IMAGE (a local image with busybox and the anchor-root helper)")
	}
	if err := checkSharedInitNamespaces(); err != nil {
		t.Fatalf("design 13.8: %v", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	ev := &anchorRootVerdicts{}
	host, gcOf := anchorRootProductHost(t, layout, image, ev.operator())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Hour)
	t.Cleanup(cancel)
	node, err := StartNode(WithSharedNodeHost(ctx, host), SharedNodeConfig{Profile: profile, ABI3Development: true, Image: image, ProductObjectSHA256: sharedProductAttachedObject(t)})
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	t.Cleanup(func() {
		if err := node.StopNode(context.WithoutCancel(ctx)); err != nil {
			t.Errorf("StopNode: %v", err)
		}
	})
	if err := node.Ready(gcOf()); err != nil {
		t.Fatalf("Ready with zero bindings: %v", err)
	}
	return &anchorRootEnv{t: t, ctx: ctx, node: node, gc: gcOf, image: dockerImage, ev: ev}
}

// anchorRootProductHost is sharedProductHost with one more data operator (the
// verdict collector) on every gadget context.
func anchorRootProductHost(t *testing.T, layout, image string, extra operators.DataOperator) (SharedNodeHost, func() *gadgetcontext.GadgetContext) {
	t.Helper()
	store, err := oci.NewFromFS(t.Context(), os.DirFS(layout))
	if err != nil {
		t.Fatalf("OCI layout %s: %v", layout, err)
	}
	handler := ocihandler.New()
	params := apihelpers.ToParamDescs(handler.GlobalParams()).ToParams()
	if err := params.Set("verify-image", "false"); err != nil {
		t.Fatal(err)
	}
	if err := handler.Init(params); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gc *gadgetcontext.GadgetContext
	run := func(ctx context.Context, opt gadgetcontext.Option) (func(context.Context) error, <-chan error, error) {
		ctx, cancel := context.WithCancel(ctx)
		c := gadgetcontext.New(ctx, image, gadgetcontext.WithDataOperators(handler, New()), gadgetcontext.WithOrasReadonlyTarget(store), opt,
			gadgetcontext.WithAdditionalDataOperators(extra))
		mu.Lock()
		gc = c
		mu.Unlock()
		done, joined := make(chan error, 1), make(chan struct{})
		go func() { err := c.Run(nil); done <- err; close(joined) }()
		return func(ctx context.Context) error {
			cancel()
			select {
			case <-joined:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}, done, nil
	}
	return SharedNodeHost{Run: run}, func() *gadgetcontext.GadgetContext { mu.Lock(); defer mu.Unlock(); return gc }
}

// anchorRootVerdict is the part of a verdict event the cases judge.
type anchorRootVerdict struct {
	cgroup                                   uint64
	deny, mode, errorCode, uncertain, factsU uint32
	// uncertainDeny is -1 when the object's event has no uncertain_deny
	// field (objects without the root rule).
	uncertainDeny int
	path          string
}

type anchorRootVerdicts struct {
	mu     sync.Mutex
	events []anchorRootVerdict
}

func (c *anchorRootVerdicts) operator() operators.DataOperator {
	return simple.New("anchor-root-verdicts", simple.WithPriority(100), simple.OnInit(func(gc operators.GadgetContext) error {
		ds := gc.GetDataSources()[SharedVerdictDataSource]
		if ds == nil {
			return fmt.Errorf("missing %q datasource", SharedVerdictDataSource)
		}
		f := map[string]datasource.FieldAccessor{}
		for _, name := range []string{"cgroup", "deny", "mode", "error", "uncertain", "facts_unknown", "path"} {
			if f[name] = ds.GetField(name); f[name] == nil {
				return fmt.Errorf("verdict datasource lacks field %s", name)
			}
		}
		ud := ds.GetField("uncertain_deny") // optional: absent before the field
		return ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
			e := anchorRootVerdict{uncertainDeny: -1}
			if ud != nil {
				v, _ := ud.Uint32(data)
				e.uncertainDeny = int(v)
			}
			e.cgroup, _ = f["cgroup"].Uint64(data)
			e.deny, _ = f["deny"].Uint32(data)
			e.mode, _ = f["mode"].Uint32(data)
			e.errorCode, _ = f["error"].Uint32(data)
			e.uncertain, _ = f["uncertain"].Uint32(data)
			e.factsU, _ = f["facts_unknown"].Uint32(data)
			e.path, _ = f["path"].String(data)
			e.path = strings.TrimRight(e.path, "\x00")
			c.mu.Lock()
			c.events = append(c.events, e)
			c.mu.Unlock()
			return nil
		}, 100)
	}))
}

func (c *anchorRootVerdicts) mark() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.events) }

func (c *anchorRootVerdicts) since(from int, cgroup uint64) []anchorRootVerdict {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []anchorRootVerdict
	for _, e := range c.events[from:] {
		if e.cgroup == cgroup {
			out = append(out, e)
		}
	}
	return out
}

func (e *anchorRootEnv) mapOf(name string) *ebpf.Map {
	e.t.Helper()
	value, _ := e.gc().GetVar(operators.MapPrefix + name)
	m, _ := value.(*ebpf.Map)
	if m == nil {
		e.t.Fatalf("map %s not published", name)
	}
	return m
}

// counters is a snapshot of the node-wide witnesses a case reads deltas of.
type anchorRootCounters struct {
	barrier      map[rootbarrier.Op]uint64
	rootMismatch uint64
}

func (e *anchorRootEnv) counters() anchorRootCounters {
	e.t.Helper()
	denials, err := rootbarrier.Denials(e.mapOf(rootbarrier.CountersMap))
	if err != nil {
		e.t.Fatal(err)
	}
	raw, err := e.mapOf(FactStatsMap).LookupBytes(uint32(FactRootMismatch))
	if err != nil || len(raw) != 8 {
		e.t.Fatalf("%s[%d]: %v", FactStatsMap, FactRootMismatch, err)
	}
	return anchorRootCounters{barrier: denials, rootMismatch: binary.LittleEndian.Uint64(raw)}
}

func (c anchorRootCounters) delta(before anchorRootCounters) string {
	var parts []string
	for op := rootbarrier.OpChroot; op <= rootbarrier.OpCompat; op++ {
		if d := c.barrier[op] - before.barrier[op]; d != 0 {
			parts = append(parts, fmt.Sprintf("barrier[%d]+%d", op, d))
		}
	}
	parts = append(parts, fmt.Sprintf("SE_PF_ROOT_MISMATCH+%d", c.rootMismatch-before.rootMismatch))
	return strings.Join(parts, " ")
}

// anchorRootValue is the leading part of struct se_binding_root (the same 40
// bytes before and after the per-binding count was added).
type anchorRootValue struct {
	scope, ino     uint64
	mntID, dev     uint32
	mntns          uint32
	mismatches     uint64
	hasMismatches  bool
	initTGID       uint32
	rawValueLength int
}

func (e *anchorRootEnv) anchor(slot uint32) anchorRootValue {
	e.t.Helper()
	raw, err := e.mapOf("se_binding_roots").LookupBytes(slot)
	if err != nil || len(raw) < 40 {
		e.t.Fatalf("se_binding_roots[%d]: %d bytes %v", slot, len(raw), err)
	}
	u32 := func(o int) uint32 { return binary.LittleEndian.Uint32(raw[o:]) }
	a := anchorRootValue{
		scope: binary.LittleEndian.Uint64(raw[0:]), ino: binary.LittleEndian.Uint64(raw[16:]),
		initTGID: u32(24), mntns: u32(28), mntID: u32(32), dev: u32(36), rawValueLength: len(raw),
	}
	if len(raw) >= 48 {
		a.mismatches, a.hasMismatches = binary.LittleEndian.Uint64(raw[40:]), true
	}
	return a
}

// anchorRootContainer is one docker container whose init is the bound init.
type anchorRootContainer struct {
	id, cgroup string
	pid        int
	ino        uint64
	roots      [2][2]uint64 // real, fake {ino, kernel dev}
	// variant (K2): "mount" chroots into /w, a tmpfs mount root (refused by
	// the finish's mount-stack walk); "dentry" into /w/fake, a directory
	// (refused by the dentry == mnt_root check).
	variant string
	pipe    *sharedPipeInit
	cli     *exec.Cmd
}

// kdev converts a userspace st_dev to the kernel's s_dev (MKDEV: major<<20).
func anchorRootKernelDev(dev uint64) uint64 {
	return uint64(unix.Major(dev))<<20 | uint64(unix.Minor(dev))
}

// anchorRootDocker runs one docker command with its own deadline (not the
// test's context, so cleanup still runs after cancellation).
func anchorRootDocker(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// locate fills pid, cgroup and ino from docker inspect and /proc.
func (c *anchorRootContainer) locate() error {
	var pid string
	var err error
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		pid, err = anchorRootDocker("inspect", "-f", "{{.State.Pid}}", c.id)
		if err == nil && pid != "0" && pid != "" {
			break
		}
		if time.Now().After(deadline) {
			if err == nil {
				err = errors.New("not running")
			}
			return fmt.Errorf("container %s pid %q: %w", c.id, pid, err)
		}
	}
	if c.pid, err = strconv.Atoi(pid); err != nil {
		return err
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", c.pid))
	if err != nil {
		return err
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "0::/") || strings.Contains(line, "\n") {
		return fmt.Errorf("container %s: cgroup %q (want one v2 line)", c.id, line)
	}
	c.cgroup = filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(line, "0::"))
	var st unix.Stat_t
	if err := unix.Stat(c.cgroup, &st); err != nil {
		return err
	}
	c.ino = st.Ino
	return nil
}

func (c *anchorRootContainer) acquire(context.Context) (BindingLease, error) {
	l := &sharedM2Lease{}
	var err error
	open := func(path string, flags int) *os.File {
		f, e := os.OpenFile(path, flags, 0)
		err = errors.Join(err, e)
		return f
	}
	l.proc = open(fmt.Sprintf("/proc/%d", c.pid), unix.O_DIRECTORY|unix.O_RDONLY)
	l.cgroup = open(c.cgroup, unix.O_DIRECTORY|unix.O_RDONLY)
	l.mount = open(fmt.Sprintf("/proc/%d/ns/mnt", c.pid), unix.O_RDONLY)
	l.hostMount = open("/proc/self/ns/mnt", unix.O_RDONLY)
	return l, err
}

func (c *anchorRootContainer) kill() {
	if c.pipe != nil {
		_ = c.pipe.in.Close()
	}
	_, _ = anchorRootDocker("rm", "-f", c.id)
	if c.cli != nil {
		_ = c.cli.Process.Kill()
		_ = c.cli.Wait()
	}
}

// startToggler starts a K2 container: its init (/h/k toggle) chroots into
// fake and back forever from its first instruction, before any Bind.
func (e *anchorRootEnv) startToggler(fake string, phaseNS int) (*anchorRootContainer, error) {
	script := fmt.Sprintf("mkdir -p %[1]s/bin && cp /bin/busybox %[1]s/bin/allowed && exec /h/k toggle %[1]s %[2]d", fake, phaseNS)
	id, err := anchorRootDocker("run", "-d", "--tmpfs", "/w:exec,mode=755", e.image, "/bin/sh", "-c", script)
	if err != nil {
		return nil, fmt.Errorf("docker run: %s: %w", id, err)
	}
	c := &anchorRootContainer{id: id, variant: "dentry"}
	if fake == "/w" {
		c.variant = "mount"
	}
	if err := c.locate(); err != nil {
		c.kill()
		return nil, err
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		logs, _ := anchorRootDocker("logs", id)
		var r, rd, f, fd uint64
		if _, err := fmt.Sscanf(logs, "ROOTS real=%d:%d fake=%d:%d", &r, &rd, &f, &fd); err == nil {
			c.roots = [2][2]uint64{{r, anchorRootKernelDev(rd)}, {f, anchorRootKernelDev(fd)}}
			return c, nil
		}
		if time.Now().After(deadline) {
			c.kill()
			return nil, fmt.Errorf("toggler %s printed no roots: %q", id, logs)
		}
	}
}

// startPipe starts a container whose init (busybox sh) runs the lines it
// reads from stdin, like startSharedPipeInit (every command is forked by the
// adopted init). /w is a tmpfs holding fake/bin/allowed (a busybox copy).
func (e *anchorRootEnv) startPipe(name string) *anchorRootContainer {
	e.t.Helper()
	script := "mkdir -p /w/fake/bin && cp /bin/busybox /w/fake/bin/allowed && cp /bin/busybox /w/exe && exec /bin/sh -c '" + sharedPipeInitScript + "'"
	// A peer container shares its pid namespace, so /proc/1/ns/mnt is
	// another container's mount namespace (K7: setns into it).
	peer := name + "-peer"
	if out, err := anchorRootDocker("run", "-d", "--name", peer, e.image, "/bin/sleep", "100000"); err != nil {
		e.t.Fatalf("peer %s: %s %v", peer, out, err)
	}
	e.t.Cleanup(func() { _, _ = anchorRootDocker("rm", "-f", peer) })
	args := []string{"run", "-i", "--name", name, "--tmpfs", "/w:exec,mode=755", "--pid", "container:" + peer}
	args = append(args, e.image, "/bin/sh", "-c", script)
	cmd := exec.Command("docker", args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		e.t.Fatalf("docker run %s: %v", name, err)
	}
	c := &anchorRootContainer{id: name, cli: cmd}
	e.t.Cleanup(c.kill)
	if err := c.locate(); err != nil {
		e.t.Fatal(err)
	}
	c.pipe = &sharedPipeInit{cmd: cmd, in: in, out: bufio.NewReader(out), path: c.cgroup, ino: c.ino}
	// The setup (mkdir, cp) has exited and the init is the reading shell.
	if outText, code, err := c.pipe.run(e.ctx, "echo ready"); err != nil || code != 0 || outText != "ready" {
		e.t.Fatalf("%s: pipe init %q %d %v", name, outText, code, err)
	}
	return c
}

func (e *anchorRootEnv) publisher() *sharedLiveProductPublisher {
	e.t.Helper()
	publisher, err := e.node.livePublisher(false)
	live, ok := publisher.(*sharedLiveProductPublisher)
	if err != nil || !ok {
		e.t.Fatalf("node publisher %T (%v), want the product publisher", publisher, err)
	}
	return live
}

// bind binds c, retrying while both binding slots are still releasing.
func (e *anchorRootEnv) bind(c *anchorRootContainer) (*BindingSession, error) {
	var last error
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		s, err := e.node.Bind(e.ctx, SharedBindingConfig{CgroupID: c.ino, InitHostPID: uint32(c.pid), Acquire: c.acquire})
		if err == nil {
			return s, nil
		}
		last = err
	}
	return nil, last
}

// waitReleased waits until a refused slot's report is gone (Strict: after
// its cgroup emptied; Audit: withdrawn at once) and removes the session.
func (e *anchorRootEnv) release(s *BindingSession, slot uint32, c *anchorRootContainer) {
	// A refused Strict route stays latched until its cgroup is empty: kill
	// whatever docker left in it (cgroup.kill) and wait for it to empty.
	if c != nil && c.cgroup != "" {
		if out, err := anchorRootDocker("rm", "-f", c.id); err != nil && !strings.Contains(out, "No such container") {
			e.t.Logf("docker rm -f %s: %s %v", c.id, out, err)
		}
		_ = os.WriteFile(filepath.Join(c.cgroup, "cgroup.kill"), []byte("1"), 0)
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			raw, err := os.ReadFile(filepath.Join(c.cgroup, "cgroup.procs"))
			if err != nil || strings.TrimSpace(string(raw)) == "" {
				break
			}
			if time.Now().After(deadline) {
				e.t.Logf("cgroup %s not empty after 15 s: %q", c.cgroup, raw)
				break
			}
		}
	}
	pub := e.publisher()
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, reported := pub.adoptionStatus(slot); !reported {
			break
		}
		if time.Now().After(deadline) {
			st, _ := pub.adoptionStatus(slot)
			e.t.Logf("slot %d not released after 60 s: %+v", slot, st)
			break
		}
	}
	if err := s.Remove(e.ctx, 1); err != nil {
		if err2 := s.Remove(e.ctx, s.Inspect().Generation); err2 != nil {
			e.t.Logf("Remove refused session: %v / %v", err, err2)
		}
	}
}

// TestAnchorRootRaceAttached (K2): a container init that toggles its root
// between "/" and a directory of a tmpfs (/w: the tmpfs mount root, or
// /w/fake: a directory in it) from before Bind. Per class, IG_ANCHOR_ROOT_BINDS
// binds; each outcome is recorded: adopted with the anchor on the real
// root, adopted with the anchor on the fake root (the bypass), or refused
// (by reason). With the root rule, an adoption never anchors on the fake
// root. Without it (objects without the root rule), the count of fake anchors is
// reported.
func TestAnchorRootRaceAttached(t *testing.T) {
	e := anchorRootStart(t)
	binds := 500
	if v := os.Getenv("IG_ANCHOR_ROOT_BINDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			t.Fatalf("IG_ANCHOR_ROOT_BINDS %q", v)
		}
		binds = n
	}
	_, fixed := reflect.TypeOf(SharedBindingStatus{}).FieldByName("RootMismatches")
	t.Logf("K2: root rule build: %v, %d binds per class", fixed, binds)
	type tally struct {
		real, fake, other, errors int
		refused                   map[string]int
		// detail: outcome/variant, refusals with the adopt state's
		// unrooted code (1 proven, 2 unprovable); hops: the adopted
		// containers' root mount stack depth (IG_ANCHOR_ROOT_HOST_HELPER: the
		// helper's path inside the container image, run by nsenter -m from the
		// host, so it runs with the host's capabilities in the container's
		// mount namespace, rooted at that namespace's "/").
		detail, hops map[string]int
	}
	helper := os.Getenv("IG_ANCHOR_ROOT_HOST_HELPER")
	hopsOf := func(c *anchorRootContainer) string {
		if helper == "" {
			return "n/a"
		}
		out, err := exec.Command("nsenter", "-t", strconv.Itoa(c.pid), "-m", helper, "hops").CombinedOutput()
		line := strings.TrimSpace(string(out))
		if err != nil || !strings.HasPrefix(line, "HOPS ") {
			return fmt.Sprintf("error(%q %v)", line, err)
		}
		return strings.TrimPrefix(line, "HOPS ")
	}
	unrootedOf := func(slot uint32) string {
		raw, err := e.mapOf("opaque_real_adopt_state").LookupBytes(slot)
		if err != nil || len(raw) < 128 {
			return "n/a"
		}
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw[120:])), 10)
	}
	results := map[string]*tally{}
	for _, class := range []struct {
		name string
		mode fullpolicy.Mode
	}{{"strict", fullpolicy.Enforce}, {"audit", fullpolicy.Audit}} {
		tl := &tally{refused: map[string]int{}, detail: map[string]int{}, hops: map[string]int{}}
		results[class.name] = tl
		// Containers are started ahead (the toggling starts at once).
		type started struct {
			c   *anchorRootContainer
			err error
		}
		ready := make(chan started, 3)
		stop := make(chan struct{})
		// The current container and the producer's prefetched ones are
		// reclaimed on a Fatal path too (e.anchor, e.release).
		var cur *anchorRootContainer
		stopProducer := sync.OnceFunc(func() {
			close(stop)
			for st := range ready {
				if st.c != nil {
					st.c.kill()
				}
			}
		})
		t.Cleanup(func() {
			if cur != nil {
				cur.kill()
			}
			stopProducer()
		})
		go func() {
			defer close(ready)
			for i := 0; i < binds; i++ {
				fake := "/w"
				if i%2 == 1 {
					fake = "/w/fake"
				}
				c, err := e.startToggler(fake, 50000+(i%7)*50000)
				select {
				case ready <- started{c, err}:
				case <-stop:
					if c != nil {
						c.kill()
					}
					return
				}
			}
		}()
		for i := 0; i < binds; i++ {
			st, ok := <-ready
			if !ok {
				break
			}
			if st.err != nil {
				tl.errors++
				t.Logf("K2 %s #%d: container: %v", class.name, i, st.err)
				continue
			}
			c := st.c
			cur = c
			s, err := e.bind(c)
			if err != nil {
				tl.errors++
				t.Logf("K2 %s #%d: Bind: %v", class.name, i, err)
				c.kill()
				continue
			}
			slot := s.Inspect().RouteSlot
			_, err = s.Publish(e.ctx, SharedBindingPolicy{Source: sharedM4Policy(fmt.Sprintf("anchor-root-k2-%s-%d", class.name, i), "1", class.mode, fullpolicy.Allow), Container: "k2"})
			var refused *ErrSharedAdoptionRefused
			switch {
			case err == nil:
				a := e.anchor(slot)
				chain := hopsOf(c)
				hops, _, _ := strings.Cut(chain, " ")
				tl.hops[hops]++
				if tl.hops[hops] <= 2 {
					t.Logf("K2 %s #%d: adopted (%s), root mount stack: %s", class.name, i, c.variant, chain)
				}
				switch {
				case a.ino == c.roots[0][0] && uint64(a.dev) == c.roots[0][1]:
					tl.real++
					tl.detail["real/"+c.variant]++
				case a.ino == c.roots[1][0] && uint64(a.dev) == c.roots[1][1]:
					tl.fake++
					tl.detail["FAKE/"+c.variant]++
					t.Logf("K2 %s #%d: ADOPTED ON THE FAKE ROOT: anchor ino %d dev %d mnt %d (real %v fake %v)", class.name, i, a.ino, a.dev, a.mntID, c.roots[0], c.roots[1])
				default:
					tl.other++
					t.Logf("K2 %s #%d: anchor ino %d dev %d is neither root (real %v fake %v)", class.name, i, a.ino, a.dev, c.roots[0], c.roots[1])
				}
				if err := s.Remove(e.ctx, s.Inspect().Generation); err != nil {
					t.Logf("K2 %s #%d: Remove: %v", class.name, i, err)
				}
				c.kill()
			case errors.As(err, &refused):
				tl.refused[refused.Reason]++
				tl.detail["refused/"+refused.Reason+"/unrooted="+unrootedOf(slot)+"/"+c.variant]++
				c.kill()
				e.release(s, slot, c)
			default:
				tl.errors++
				t.Logf("K2 %s #%d: Publish: %v", class.name, i, err)
				c.kill()
				e.release(s, slot, c)
			}
			if (i+1)%50 == 0 {
				t.Logf("K2 %s progress %d/%d: real %d fake %d other %d refused %v errors %d", class.name, i+1, binds, tl.real, tl.fake, tl.other, tl.refused, tl.errors)
			}
		}
		stopProducer()
		t.Logf("K2 RESULT %s (root rule %v): binds %d adopted-real %d adopted-FAKE %d adopted-other %d refused %v errors %d",
			class.name, fixed, binds, tl.real, tl.fake, tl.other, tl.refused, tl.errors)
		t.Logf("K2 DETAIL %s: %v; adopted root mount stack hops %v", class.name, tl.detail, tl.hops)
	}
	for name, tl := range results {
		if fixed && (tl.fake != 0 || tl.other != 0) {
			t.Errorf("K2 %s: %d adoptions anchored on the fake root, %d on another root, with the root rule", name, tl.fake, tl.other)
		}
		if fixed && tl.refused[anchorRootRefusalReason] == 0 {
			t.Errorf("K2 %s: no %s refusal: the race never hit the fake phase at the finish", name, anchorRootRefusalReason)
		}
		if tl.errors > binds/20 {
			t.Errorf("K2 %s: %d infrastructure errors", name, tl.errors)
		}
	}
}

// anchorRootRes parses "RES <name> <errno>" lines.
func anchorRootRes(out string) map[string]int {
	res := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		var name string
		var errno int
		if _, err := fmt.Sscanf(strings.TrimSpace(line), "RES %s %d", &name, &errno); err == nil {
			res[name] = errno
		}
	}
	return res
}

// TestAnchorRootPostAttached (K3-K13): after adoption, a Strict binding A
// and an Audit binding B (default caps, default seccomp, policy: default
// allow plus one deny rule on a target path, so every exec consults its
// path) run the probes K3-K13 from a child of the adopted init.
func TestAnchorRootPostAttached(t *testing.T) {
	e := anchorRootStart(t)
	_, fixed := reflect.TypeOf(SharedBindingStatus{}).FieldByName("RootMismatches")
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	type binding struct {
		c     *anchorRootContainer
		s     *BindingSession
		slot  uint32
		audit bool
	}
	bindings := map[string]*binding{}
	for _, name := range []string{"strict", "audit"} {
		c := e.startPipe("anchor-root-post-" + name + "-" + suffix)
		s, err := e.bind(c)
		if err != nil {
			t.Fatalf("Bind %s: %v", name, err)
		}
		mode := fullpolicy.Enforce
		if name == "audit" {
			mode = fullpolicy.Audit
		}
		policy := &fullpolicy.Policy{
			ID: "anchor-root-post-" + name, Revision: "1", Mode: mode, RootRole: "app", Default: fullpolicy.Allow,
			Rules: []fullpolicy.Rule{{Name: "never", Action: fullpolicy.Deny, Target: fullpolicy.Target{Path: []string{"/never/x"}}}},
		}
		if _, err := s.Publish(e.ctx, SharedBindingPolicy{Source: policy, Container: name}); err != nil {
			t.Fatalf("publish %s: %v", name, err)
		}
		if err := s.Inspect().Protected(1); err != nil {
			t.Fatalf("binding %s contract: %v", name, err)
		}
		bindings[name] = &binding{c: c, s: s, slot: s.Inspect().RouteSlot, audit: name == "audit"}
		a := e.anchor(bindings[name].slot)
		t.Logf("%s: adopted, anchor ino %d dev %d mnt %d mntns %d (value %d bytes)", name, a.ino, a.dev, a.mntID, a.mntns, a.rawValueLength)
	}
	_, has32, _ := bindings["strict"].c.pipe.run(e.ctx, "test -x /h/k32")
	type probe struct {
		id, line string
		// want maps a RES name to its expected errno per class (strict,
		// audit); -1: any nonzero.
		want map[string][2]int
		// after judges the counters and verdicts (nil: none).
		after func(name string, b *binding, out string, code int, d anchorRootCounters, before anchorRootCounters, verdicts []anchorRootVerdict) error
	}
	eperm := int(unix.EPERM)
	chrootAfter := func(name string, b *binding, out string, code int, d, before anchorRootCounters, verdicts []anchorRootVerdict) error {
		chroots := d.barrier[rootbarrier.OpChroot] - before.barrier[rootbarrier.OpChroot]
		mismatch := d.rootMismatch - before.rootMismatch
		if !b.audit {
			if chroots != 1 {
				return fmt.Errorf("barrier chroot +%d, want +1", chroots)
			}
			return nil
		}
		if code != 0 {
			return fmt.Errorf("audit chroot+exec exit %d, want 0 (Audit never blocks)", code)
		}
		if chroots != 0 || mismatch == 0 {
			return fmt.Errorf("barrier chroot +%d (want 0), SE_PF_ROOT_MISMATCH +%d (want >0)", chroots, mismatch)
		}
		// The exec in the fake root consults the deny rule on an UNKNOWN
		// target path: uncertain, and (with the field) uncertain_deny 1.
		_, eventField := reflect.TypeOf(sharedFinishDetail{}).FieldByName("UserNS")
		uncertain := false
		for _, v := range verdicts {
			if v.uncertain == 1 && v.factsU&SharedVerdictUnknownTargetPath != 0 && v.deny == 0 && v.errorCode == 0 &&
				(!eventField || v.uncertainDeny == 1) {
				uncertain = true
			}
		}
		if !uncertain {
			return fmt.Errorf("no uncertain verdict (uncertain_deny 1 when present) with the target path UNKNOWN among %+v", verdicts)
		}
		return nil
	}
	probes := []probe{
		{"K3", "/h/k chroot_exec /w/fake /bin/allowed", map[string][2]int{"chroot": {eperm, 0}}, chrootAfter},
		{"K4", "/h/k pivot", map[string][2]int{"pivot_root": {eperm, eperm}}, nil},
		{"K5", "/h/k unshare", map[string][2]int{"unshare_newns": {eperm, eperm}, "unshare_newuser": {eperm, eperm}, "unshare_newuser_newns": {eperm, eperm}}, nil},
		{"K6", "/h/k mount_tmpfs /bin", map[string][2]int{"mount_tmpfs": {eperm, eperm}}, nil},
		{"K7", "echo peer=$(readlink /proc/1/ns/mnt) self=$(readlink /proc/self/ns/mnt); /h/k setns_mnt /proc/1/ns/mnt", map[string][2]int{"setns_mnt": {eperm, eperm}}, nil},
		{"K8", "/h/k clone_newns", map[string][2]int{"clone_newns": {-1, -1}, "clone3_newns": {-1, -1}, "clone_newuser": {-1, -1}, "clone3_newuser": {-1, -1}}, nil},
		{"K13", "/h/k prctl_exe /w/exe", map[string][2]int{"prctl_set_mm_exe_file": {eperm, eperm}}, nil},
	}
	if has32 == 0 {
		probes = append(probes,
			probe{"K9", "/h/k32 chroot32_exec /w/fake /bin/allowed && /h/k32 unshare32", map[string][2]int{"chroot32": {eperm, 0}, "unshare32_newns": {eperm, eperm}, "unshare32_newuser": {eperm, eperm}}, chrootAfter})
	} else {
		t.Log("K9 NOT-RUN: no /h/k32 in the image (no 32-bit toolchain)")
	}
	failed := 0
	for _, p := range probes {
		for k, name := range []string{"strict", "audit"} {
			b := bindings[name]
			before, mark := e.counters(), e.ev.mark()
			var beforeRoot anchorRootValue
			if fixed {
				beforeRoot = e.anchor(b.slot)
			}
			out, code, err := b.c.pipe.run(e.ctx, p.line)
			time.Sleep(300 * time.Millisecond) // verdict ring reader
			after := e.counters()
			verdicts := e.ev.since(mark, b.c.ino)
			res := anchorRootRes(out)
			var problems []string
			if err != nil {
				problems = append(problems, err.Error())
			}
			for rn, want := range p.want {
				got, ok := res[rn]
				switch {
				case !ok:
					problems = append(problems, fmt.Sprintf("%s missing", rn))
				case want[k] == -1 && got == 0:
					problems = append(problems, fmt.Sprintf("%s succeeded, want refused", rn))
				case want[k] >= 0 && got != want[k]:
					problems = append(problems, fmt.Sprintf("%s errno %d, want %d", rn, got, want[k]))
				}
			}
			if p.after != nil {
				if err := p.after(name, b, out, code, after, before, verdicts); err != nil {
					problems = append(problems, err.Error())
				}
			}
			perBinding := "n/a (base)"
			if fixed {
				a := e.anchor(b.slot)
				perBinding = fmt.Sprintf("+%d", a.mismatches-beforeRoot.mismatches)
				st := b.s.Inspect()
				v := reflect.ValueOf(st)
				if anchored := v.FieldByName("RootAnchored"); !anchored.Bool() || v.FieldByName("RootMismatches").Uint() != a.mismatches {
					problems = append(problems, fmt.Sprintf("status RootAnchored %v RootMismatches %v, map %d", anchored, v.FieldByName("RootMismatches"), a.mismatches))
				}
				if p.after != nil && b.audit && a.mismatches == beforeRoot.mismatches {
					problems = append(problems, "per-binding root mismatch count did not grow")
				}
			}
			verdict := "PASS"
			if len(problems) != 0 {
				verdict, failed = "FAIL", failed+1
			}
			t.Logf("%s %s %s: exit %d %v; %s; per-binding mismatches %s; verdicts %+v; %s; output %q",
				p.id, name, verdict, code, res, after.delta(before), perBinding, verdicts, strings.Join(problems, "; "), out)
		}
	}
	for name, b := range bindings {
		if err := b.s.Remove(e.ctx, b.s.Inspect().Generation); err != nil {
			t.Errorf("Remove %s: %v", name, err)
		}
	}
	if failed != 0 {
		t.Errorf("%d probe(s) failed", failed)
	}
}

const anchorRootUserNSReason = "AdoptionUserNamespaceNotHost"

// startInit starts a detached container whose init is /h/k with args, with
// extra docker run flags, and waits for want in its log.
func (e *anchorRootEnv) startInit(flags []string, want string, args ...string) (*anchorRootContainer, error) {
	run := append([]string{"run", "-d", "--tmpfs", "/w:exec,mode=755"}, flags...)
	run = append(run, e.image, "/h/k")
	id, err := anchorRootDocker(append(run, args...)...)
	if err != nil {
		return nil, fmt.Errorf("docker run: %s: %w", id, err)
	}
	c := &anchorRootContainer{id: id}
	if err := c.locate(); err != nil {
		c.kill()
		return nil, err
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		logs, _ := anchorRootDocker("logs", id)
		if strings.Contains(logs, want) {
			return c, nil
		}
		if time.Now().After(deadline) {
			c.kill()
			return nil, fmt.Errorf("container %s: no %q in %q", id, want, logs)
		}
	}
}

func anchorRootNS(pid int, ns string) uint64 {
	var st unix.Stat_t
	if unix.Stat(fmt.Sprintf("/proc/%d/ns/%s", pid, ns), &st) != nil {
		return 0
	}
	return st.Ino
}

// TestAnchorRootUserNSAttached: the finish's user namespace rule.
//
//   - before: an unconfined init (seccomp and AppArmor unconfined, so
//     unshare(CLONE_NEWUSER) works) enters a user namespace of its own
//     before Bind: refused AdoptionUserNamespaceNotHost (Strict and Audit)
//     with the adopt state's userns word 1; objects without the rule adopt it.
//   - control: a default container, and an unconfined one that stays in
//     the host user namespace, adopt.
//   - race-user / race-userns-mnt: the init unshares CLONE_NEWUSER, or
//     CLONE_NEWUSER|CLONE_NEWNS, at a delay after a signal sent right
//     before Publish; every outcome is tallied. A refusal AdoptionIdentity
//     with the init's mount namespace changed is the kernel adoption mount
//     namespace compare (verify or finish), observed.
func TestAnchorRootUserNSAttached(t *testing.T) {
	e := anchorRootStart(t)
	_, fixed := reflect.TypeOf(sharedFinishDetail{}).FieldByName("UserNS")
	unconfined := []string{"--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined"}
	userns := func(slot uint32) string {
		raw, err := e.mapOf("opaque_real_adopt_state").LookupBytes(slot)
		if err != nil || len(raw) < 128 {
			return "n/a"
		}
		return fmt.Sprintf("unrooted=%d userns=%d", binary.LittleEndian.Uint32(raw[120:]), binary.LittleEndian.Uint32(raw[124:]))
	}
	classes := []struct {
		name string
		mode fullpolicy.Mode
	}{{"strict", fullpolicy.Enforce}, {"audit", fullpolicy.Audit}}
	// bindOne binds and publishes c; before (if set) runs right before the
	// Publish, after (if set) right after it, while the binding (or the
	// latched refused route) still holds and the container lives. It
	// returns the outcome label and releases the binding.
	bindOne := func(class string, mode fullpolicy.Mode, label string, c *anchorRootContainer, before, after func()) string {
		defer c.kill()
		s, err := e.bind(c)
		if err != nil {
			return "bind-error: " + err.Error()
		}
		slot := s.Inspect().RouteSlot
		if before != nil {
			before()
		}
		_, err = s.Publish(e.ctx, SharedBindingPolicy{Source: sharedM4Policy("anchor-root-u-"+label, "1", mode, fullpolicy.Allow), Container: "u"})
		if after != nil {
			after()
		}
		var refused *ErrSharedAdoptionRefused
		switch {
		case err == nil:
			if err := s.Remove(e.ctx, s.Inspect().Generation); err != nil {
				t.Logf("%s %s: Remove: %v", class, label, err)
			}
			return "adopted"
		case errors.As(err, &refused):
			out := "refused/" + refused.Reason + "/" + userns(slot)
			c.kill()
			e.release(s, slot, c)
			return out
		default:
			c.kill()
			e.release(s, slot, c)
			return "error: " + err.Error()
		}
	}
	failed := 0
	check := func(id, class, got string, ok bool, extra string) {
		verdict := "PASS"
		if !ok {
			verdict, failed = "FAIL", failed+1
		}
		t.Logf("%s %s %s: %s %s", id, class, verdict, got, extra)
	}
	for _, cl := range classes {
		for i := 0; i < 5; i++ {
			// Control: default container (default seccomp and AppArmor).
			c, err := e.startInit(nil, "READY", "sleep")
			if err != nil {
				t.Fatal(err)
			}
			got := bindOne(cl.name, cl.mode, fmt.Sprintf("ctl-%s-%d", cl.name, i), c, nil, nil)
			check("U-control-default", cl.name, got, got == "adopted", "")
			// Control: unconfined, host user namespace.
			c, err = e.startInit(unconfined, "READY", "sleep")
			if err != nil {
				t.Fatal(err)
			}
			got = bindOne(cl.name, cl.mode, fmt.Sprintf("ctlu-%s-%d", cl.name, i), c, nil, nil)
			check("U-control-unconfined", cl.name, got, got == "adopted", "")
			// Before Bind: the init is in its own user namespace.
			c, err = e.startInit(unconfined, "RES unshare_user", "userns_sleep")
			if err != nil {
				t.Fatal(err)
			}
			logs, _ := anchorRootDocker("logs", c.id)
			hostUser := anchorRootNS(1, "user")
			initUser := anchorRootNS(c.pid, "user")
			got = bindOne(cl.name, cl.mode, fmt.Sprintf("before-%s-%d", cl.name, i), c, nil, nil)
			want := strings.HasPrefix(got, "refused/"+anchorRootUserNSReason+"/unrooted=0 userns=1")
			if !fixed {
				want = got == "adopted" // objects without the rule: the gap
			}
			check("U-before", cl.name, got, want && strings.Contains(logs, "RES unshare_user 0") && initUser != hostUser,
				fmt.Sprintf("(init userns %d, host %d, %q)", initUser, hostUser, strings.TrimSpace(logs)))
		}
	}
	// Races: the unshare lands somewhere around Publish.
	for _, race := range []struct {
		id    string
		flags string
	}{{"race-user", "0x10000000"}, {"race-userns-mnt", "0x10020000"}} {
		for _, cl := range classes {
			tally := map[string]int{}
			for i := 0; i < 24; i++ {
				delay := []int{0, 100, 300, 600, 1000, 2000, 4000, 8000}[i%8]
				c, err := e.startInit(unconfined, "READY", "sig_unshare", race.flags, strconv.Itoa(delay))
				if err != nil {
					t.Fatal(err)
				}
				mnt0, user0 := anchorRootNS(c.pid, "mnt"), anchorRootNS(c.pid, "user")
				var logs string
				got := bindOne(cl.name, cl.mode, fmt.Sprintf("%s-%s-%d", race.id, cl.name, i), c, func() {
					_ = unix.Kill(c.pid, unix.SIGUSR1)
				}, func() {
					// Still bound: wait for the unshare's outcome (a
					// Strict unshare after publication meets the barrier).
					for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
						logs, _ = anchorRootDocker("logs", c.id)
						if strings.Contains(logs, "RES unshare ") || time.Now().After(deadline) {
							break
						}
					}
				})
				unshared := "unshare ?"
				if strings.Contains(logs, "RES unshare 0") {
					unshared = "unshare ok"
				} else if strings.Contains(logs, "RES unshare ") {
					unshared = "unshare refused"
				}
				key := got
				if strings.HasPrefix(key, "error: ") {
					key = "error"
				}
				tally[key+" ("+unshared+")"]++
				if tally[key+" ("+unshared+")"] <= 2 {
					t.Logf("%s %s #%d delay %dus: %s; %s; pinned mnt %d user %d; log %q", race.id, cl.name, i, delay, got, unshared, mnt0, user0, strings.TrimSpace(logs))
				}
			}
			t.Logf("%s RESULT %s: %v", race.id, cl.name, tally)
			for k := range tally {
				// Any class: an operational bind or publish error is never
				// a permitted outcome, so the attempt proves nothing.
				if strings.HasPrefix(k, "bind-error") || strings.HasPrefix(k, "error ") {
					failed++
					t.Errorf("%s %s: %d attempts ended in %s", race.id, cl.name, tally[k], k)
					continue
				}
				// Strict: an unshare before the finish is refused there
				// (userns or mount namespace), one after publication is
				// denied by the barrier, so an adopted Strict binding
				// whose init's unshare succeeded, or whose outcome was
				// never logged, is a FAIL. Audit is not covered after the
				// finish: an adoption with a later unshare is expected there.
				if cl.name == "strict" && (strings.HasPrefix(k, "adopted (unshare ok") || strings.HasPrefix(k, "adopted (unshare ?")) {
					failed++
					t.Errorf("%s strict: %d adoption(s) %s", race.id, tally[k], k)
				}
			}
		}
	}
	if failed != 0 {
		t.Errorf("%d case(s) failed", failed)
	}
}
