// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestSharedProductArgvAttached (SUB-10871): argv predicates on the product
// node, A Strict and B Audit, same policy (default allow, deny an argument
// equal to "argv-deny" or starting with "--deny-prefix="):
//
//   - match and no match: Strict denies the match, Audit runs it;
//   - the bounds: 64 arguments and 4096 bytes run, 65 arguments and more
//     than 4096 bytes are UNKNOWN (Strict denies, Audit runs), and the
//     verdict event names the reason;
//   - a script started by path: its interpreter pass is UNKNOWN;
//   - an ia32 compat exec (amd64, when the kernel runs ia32 binaries): UNKNOWN;
//   - a thread that rewrites the argument during the exec: Strict never runs
//     the target with "argv-deny"; no task the commit check kills produces
//     marker output (the target is a static binary that writes argv[1] to
//     stdout in its first few instructions); Audit records the changed argv;
//   - an allow-list revision of A: an argument the policy allows runs, any
//     other is denied;
//   - exec latency (median, p99) with and without an argv rule.
//
// Environment: as TestSharedProductNodeReadyAttached (layout, image, object,
// two ig-product-load-* cgroups). IG_SHARED_ARGV_RACE_TRIES (default 2000)
// and IG_SHARED_ARGV_BENCH_EXECS (default 2000) size the race and the
// latency run.
func TestSharedProductArgvAttached(t *testing.T) {
	switch os.Getenv("IG_SHARED_ARGV_CHILD") {
	case "race":
		sharedArgvRaceDriver()
		return
	case "flip":
		sharedArgvFlipExec()
		return
	case "bench":
		sharedArgvBench()
		return
	}
	layout, image, profile := sharedProductAttachedEnv(t)
	cgroupA, cgroupB := os.Getenv("IG_SHARED_PRODUCT_CGROUP_A"), os.Getenv("IG_SHARED_PRODUCT_CGROUP_B")
	if !strings.HasPrefix(filepath.Base(cgroupA), "ig-product-load-") || !strings.HasPrefix(filepath.Base(cgroupB), "ig-product-load-") || cgroupA == cgroupB {
		t.Fatal("two dedicated ig-product-load-* cgroups required")
	}
	if err := checkSharedInitNamespaces(); err != nil {
		t.Fatalf("design 13.8: %v", err)
	}
	ev := &anchorRootVerdicts{}
	host, gcOf := anchorRootProductHost(t, layout, image, ev.operator())
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Minute)
	defer cancel()
	node, err := StartNode(WithSharedNodeHost(ctx, host), SharedNodeConfig{Profile: profile, ABI3Development: true, Image: image, ProductObjectSHA256: sharedProductAttachedObject(t)})
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	defer func() {
		if err := node.StopNode(context.WithoutCancel(ctx)); err != nil {
			t.Errorf("StopNode: %v", err)
		}
	}()
	gc := gcOf()
	if !node.SupportsArgv() {
		t.Fatal("the product image does not advertise argv facts")
	}
	if err := node.Ready(gc); err != nil {
		t.Fatalf("Ready with zero bindings: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "argv-marker")
	if err := os.WriteFile(marker, sharedArgvMarkerELF(t, runtime.GOARCH), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "argv-script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho script\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	ia, ib := startSharedPipeInit(t, cgroupA, "ig-product-load-init-a"), startSharedPipeInit(t, cgroupB, "ig-product-load-init-b")
	a, err := node.Bind(ctx, SharedBindingConfig{CgroupID: ia.ino, InitHostPID: uint32(ia.cmd.Process.Pid), Acquire: ia.acquire})
	if err != nil {
		t.Fatalf("Bind A: %v", err)
	}
	b, err := node.Bind(ctx, SharedBindingConfig{CgroupID: ib.ino, InitHostPID: uint32(ib.cmd.Process.Pid), Acquire: ib.acquire})
	if err != nil {
		t.Fatalf("Bind B: %v", err)
	}
	run := func(p *sharedPipeInit, line string) (string, int) {
		t.Helper()
		out, code, err := p.run(ctx, line)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		return out, code
	}

	// Latency without an argv rule (A Strict, default allow).
	benchExecs := sharedArgvEnvInt(t, "IG_SHARED_ARGV_BENCH_EXECS", 2000)
	bench := fmt.Sprintf("IG_SHARED_ARGV_CHILD=bench IG_SHARED_ARGV_N=%d %s -test.run='^TestSharedProductArgvAttached$'", benchExecs, self)
	plain := sharedM4Policy("argv-a", "1", fullpolicy.Enforce, fullpolicy.Allow)
	if _, err := a.Publish(ctx, SharedBindingPolicy{Source: plain, Container: "a"}); err != nil {
		t.Fatalf("publish A without argv: %v", err)
	}
	before, _ := run(ia, bench)
	t.Logf("argv-latency without an argv rule: %s", before)

	deny := func(mode fullpolicy.Mode, id, revision string) *fullpolicy.Policy {
		p := sharedM4Policy(id, revision, mode, fullpolicy.Allow)
		p.Rules = []fullpolicy.Rule{
			{Name: "deny-arg", Action: fullpolicy.Deny, Target: fullpolicy.Target{Argv: &fullpolicy.Argv{Contains: []string{"argv-deny"}}}},
			{Name: "deny-prefix", Action: fullpolicy.Deny, Target: fullpolicy.Target{Argv: &fullpolicy.Argv{Prefix: []string{"--deny-prefix="}}}},
		}
		return p
	}
	if _, err := a.Publish(ctx, SharedBindingPolicy{Source: deny(fullpolicy.Enforce, "argv-a", "2"), Container: "a"}); err != nil {
		t.Fatalf("publish A with argv: %v", err)
	}
	if _, err := b.Publish(ctx, SharedBindingPolicy{Source: deny(fullpolicy.Audit, "argv-b", "1"), Container: "b"}); err != nil {
		t.Fatalf("publish B with argv: %v", err)
	}
	after, _ := run(ia, bench)
	t.Logf("argv-latency with an argv rule: %s", after)

	health := func() SharedArgvHealth {
		t.Helper()
		h, err := node.ArgvHealth()
		if err != nil {
			t.Fatalf("ArgvHealth: %v", err)
		}
		return h
	}
	// One exec per case; the verdict events of the case's cgroup.
	type outcome struct {
		code   int
		out    string
		events []anchorRootVerdict
	}
	exec1 := func(p *sharedPipeInit, line string) outcome {
		t.Helper()
		from := ev.mark()
		out, code := run(p, line)
		time.Sleep(200 * time.Millisecond) // the ring is read asynchronously
		return outcome{code: code, out: out, events: ev.since(from, p.ino)}
	}
	reason := func(o outcome, bit uint32) bool {
		for _, e := range o.events {
			if e.factsU&SharedVerdictUnknownArgv != 0 && e.factsU&bit == bit {
				return true
			}
		}
		return false
	}
	seq := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = strconv.Itoa(i)
		}
		return strings.Join(parts, " ")
	}
	long := strings.Repeat("a", 4200)
	cases := []struct {
		name, line string
		strict     int    // A's exit code
		bit        uint32 // the UNKNOWN reason the events must name (0: none)
		strictOut  string // A's output when it runs
	}{
		{name: "no match", line: "/bin/echo argv-fine", strict: 0, strictOut: "argv-fine"},
		{name: "contains", line: "/bin/echo argv-deny", strict: 126},
		{name: "prefix", line: "/bin/echo --deny-prefix=1", strict: 126},
		{name: "64 arguments", line: "/bin/echo " + seq(63), strict: 0, strictOut: seq(63)},
		{name: "65 arguments", line: "/bin/echo " + seq(64), strict: 126, bit: SharedVerdictArgvOverCount},
		{name: "over 4096 bytes", line: "/bin/echo " + long, strict: 126, bit: SharedVerdictArgvOverBytes},
		{name: "script by path", line: script, strict: 126, bit: SharedVerdictArgvInterp},
	}
	for _, c := range cases {
		oa, ob := exec1(ia, c.line), exec1(ib, c.line)
		t.Logf("argv-case %s: A code %d, B code %d, events A %d B %d", c.name, oa.code, ob.code, len(oa.events), len(ob.events))
		if oa.code != c.strict || (c.strict == 0 && oa.out != c.strictOut) {
			t.Errorf("%s: Strict A code %d out %.40q, want code %d", c.name, oa.code, oa.out, c.strict)
		}
		if ob.code != 0 {
			t.Errorf("%s: Audit B code %d, want 0 (Audit never blocks)", c.name, ob.code)
		}
		if c.bit != 0 && (!reason(oa, c.bit) || !reason(ob, c.bit)) {
			t.Errorf("%s: the events do not name reason %#x (A %+v, B %+v)", c.name, c.bit, oa.events, ob.events)
		}
	}

	// ia32 compat (amd64): no native argv pointer, UNKNOWN.
	if runtime.GOARCH == "amd64" {
		compat := filepath.Join(dir, "argv-ia32")
		if err := os.WriteFile(compat, sharedArgvIA32ELF(), 0o755); err != nil {
			t.Fatal(err)
		}
		// Probe ia32 support from this process, outside both bound
		// cgroups (no policy): only a binary the kernel cannot run is a
		// skip, so an Audit refusal or kill below still fails.
		var exit *exec.ExitError
		if err := exec.Command(compat).Run(); err != nil && !errors.As(err, &exit) {
			t.Logf("argv-case ia32: not run, the kernel does not run ia32 binaries: %v", err)
		} else {
			oa, ob := exec1(ia, compat), exec1(ib, compat)
			if oa.code != 77 || ob.code != 0 || !reason(oa, SharedVerdictArgvABI) || !reason(ob, SharedVerdictArgvABI) {
				t.Errorf("ia32: A code %d (want 77, its execve refused), B code %d (want 0), events A %+v B %+v", oa.code, ob.code, oa.events, ob.events)
			} else {
				t.Log("argv-case ia32: Strict refused, Audit ran, both ABI")
			}
		}
	}

	// The race: a thread rewrites argv[1] between "okokokok_" and
	// "argv-deny" while the task execs the marker.
	tries := sharedArgvEnvInt(t, "IG_SHARED_ARGV_RACE_TRIES", 2000)
	race := fmt.Sprintf("IG_SHARED_ARGV_CHILD=race IG_SHARED_ARGV_N=%d IG_SHARED_ARGV_MARKER=%s %s -test.run='^TestSharedProductArgvAttached$'", tries, marker, self)
	h0 := health()
	outA, codeA := run(ia, race)
	h1 := health()
	outB, codeB := run(ib, race)
	h2 := health()
	t.Logf("argv-race Strict A: %s (code %d); kernel changed %d killed %d kill-failed %d verify-fault %d",
		outA, codeA, h1.Changed-h0.Changed, h1.Killed-h0.Killed, h1.KillFailed, h1.VerifyFault-h0.VerifyFault)
	t.Logf("argv-race Audit B: %s (code %d); kernel changed %d killed %d", outB, codeB, h2.Changed-h1.Changed, h2.Killed-h1.Killed)
	ra, rb := sharedArgvRaceResult(t, outA), sharedArgvRaceResult(t, outB)
	if codeA != 0 || ra["ran-deny"] != 0 || ra["killed-ran"] != 0 || ra["other"] != 0 {
		t.Errorf("Strict race: %v (code %d): want no run with argv-deny, no killed task that ran, nothing else", ra, codeA)
	}
	if ra["killed"] == 0 || h1.Killed-h0.Killed != uint64(ra["killed"]) || h1.Changed-h0.Changed < uint64(ra["killed"]) {
		t.Errorf("Strict race: %d kills seen, kernel killed %d changed %d: want at least one kill, each counted", ra["killed"], h1.Killed-h0.Killed, h1.Changed-h0.Changed)
	}
	if codeB != 0 || rb["denied"] != 0 || rb["killed"] != 0 || rb["other"] != 0 || h2.Killed != h1.Killed {
		t.Errorf("Audit race: %v (code %d), kernel killed %d: Audit never blocks", rb, codeB, h2.Killed-h1.Killed)
	}
	if h2.KillFailed != 0 {
		t.Errorf("kill failures %d", h2.KillFailed)
	}

	// Allow-list revision of A: default deny, the shell and the
	// test helpers by path, echo only with "argv-allow".
	shell, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	echo, err := filepath.EvalSymlinks("/bin/echo")
	if err != nil {
		t.Fatal(err)
	}
	allow := sharedM4Policy("argv-a", "3", fullpolicy.Enforce, fullpolicy.Deny)
	allow.Rules = []fullpolicy.Rule{
		{Name: "shell", Action: fullpolicy.Allow, Target: fullpolicy.Target{Path: []string{shell}}},
		{Name: "echo-allowed", Action: fullpolicy.Allow, Target: fullpolicy.Target{Path: []string{echo}, Argv: &fullpolicy.Argv{Contains: []string{"argv-allow"}}}},
	}
	if _, err := a.Publish(ctx, SharedBindingPolicy{Source: allow, Container: "a"}); err != nil {
		t.Fatalf("revise A to the allow-list: %v", err)
	}
	if o := exec1(ia, "/bin/echo argv-allow"); o.code != 0 || o.out != "argv-allow" {
		t.Errorf("allow-list: allowed argument code %d out %q", o.code, o.out)
	}
	if o := exec1(ia, "/bin/echo argv-other"); o.code != 126 {
		t.Errorf("allow-list: other argument code %d, want 126", o.code)
	}
	if err := node.Ready(gc); err != nil {
		t.Fatalf("Ready after the argv cases: %v", err)
	}
	t.Logf("argv-health: %+v", health())
}

func sharedArgvEnvInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		t.Fatalf("%s %q", name, v)
	}
	return n
}

// sharedArgvRaceResult parses the race driver's "key=count ..." line.
func sharedArgvRaceResult(t *testing.T, out string) map[string]int {
	t.Helper()
	r := map[string]int{}
	for _, f := range strings.Fields(out) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("race output %q", out)
		}
		r[k] = n
	}
	if r["tries"] == 0 {
		t.Fatalf("race output %q", out)
	}
	return r
}

// sharedArgvRaceDriver (child mode race, inside the bound cgroup): runs
// IG_SHARED_ARGV_N flip children and prints how each ended.
func sharedArgvRaceDriver() {
	n, _ := strconv.Atoi(os.Getenv("IG_SHARED_ARGV_N"))
	self, err := os.Executable()
	if err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
	counts := map[string]int{"tries": n}
	for range n {
		cmd := exec.Command(self, "-test.run=^TestSharedProductArgvAttached$")
		cmd.Env = append(os.Environ(), "IG_SHARED_ARGV_CHILD=flip")
		var out bytes.Buffer
		cmd.Stdout = &out
		err := cmd.Run()
		var exit *exec.ExitError
		code := 0
		killed := false
		if errors.As(err, &exit) {
			if st, ok := exit.Sys().(syscall.WaitStatus); ok && st.Signaled() && st.Signal() == syscall.SIGKILL {
				killed = true
			}
			code = exit.ExitCode()
		} else if err != nil {
			counts["other"]++
			continue
		}
		switch {
		case killed && out.Len() != 0:
			counts["killed-ran"]++
		case killed:
			counts["killed"]++
		case code == 126 && out.Len() == 0:
			counts["denied"]++
		case code == 0 && out.String() == "argv-deny":
			counts["ran-deny"]++
		case code == 0 && out.Len() == 9:
			counts["ran"]++
		default:
			counts["other"]++
		}
	}
	keys := slices.Sorted(func(yield func(string) bool) {
		for k := range counts {
			if !yield(k) {
				return
			}
		}
	})
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	fmt.Println(strings.Join(parts, " "))
}

// sharedArgvFlipExec (child mode flip): a goroutine rewrites argv[1] while
// the main thread execs the marker with it. 126: the exec was refused.
func sharedArgvFlipExec() {
	runtime.GOMAXPROCS(max(runtime.GOMAXPROCS(0), 2))
	marker := os.Getenv("IG_SHARED_ARGV_MARKER")
	path := append([]byte(marker), 0)
	name := []byte("argv-marker\x00")
	buf := []byte("okokokok_\x00")
	var started atomic.Bool
	go func() {
		started.Store(true)
		for {
			copy(buf, "argv-deny")
			copy(buf, "okokokok_")
		}
	}()
	for !started.Load() {
		runtime.Gosched()
	}
	argv := []*byte{&name[0], &buf[0], nil}
	envp := []*byte{nil}
	_, _, errno := unix.Syscall(unix.SYS_EXECVE, uintptr(unsafe.Pointer(&path[0])), uintptr(unsafe.Pointer(&argv[0])), uintptr(unsafe.Pointer(&envp[0])))
	runtime.KeepAlive(path)
	runtime.KeepAlive(name)
	if errno == unix.EPERM || errno == unix.EACCES {
		os.Exit(126)
	}
	os.Exit(125)
}

// sharedArgvBench (child mode bench): IG_SHARED_ARGV_N fork+exec+wait of
// /bin/true, one at a time; prints the median and p99 in microseconds.
func sharedArgvBench() {
	n, _ := strconv.Atoi(os.Getenv("IG_SHARED_ARGV_N"))
	attr := &syscall.ProcAttr{Env: []string{}, Files: []uintptr{0, 1, 2}}
	samples := make([]time.Duration, 0, n)
	for range n {
		start := time.Now()
		pid, err := syscall.ForkExec("/bin/true", []string{"true", "argv-fine"}, attr)
		if err != nil {
			fmt.Println("error", err)
			os.Exit(1)
		}
		var st syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &st, 0, nil); err != nil || st.ExitStatus() != 0 {
			fmt.Println("error", err, st)
			os.Exit(1)
		}
		samples = append(samples, time.Since(start))
	}
	slices.Sort(samples)
	fmt.Printf("execs=%d median=%dus p99=%dus\n", n, samples[n/2].Microseconds(), samples[n*99/100].Microseconds())
}

// sharedArgvMarkerELF is a static ELF whose first few instructions set up
// and issue write(1, argv[1], 9), then exit(0): a task that reaches the
// write syscall produces the marker output.
func sharedArgvMarkerELF(t *testing.T, arch string) []byte {
	t.Helper()
	var machine uint16
	var code []byte
	switch arch {
	case "amd64":
		machine = 0x3e
		code = []byte{
			0x48, 0x8b, 0x74, 0x24, 0x10, // mov rsi, [rsp+16] (argv[1])
			0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (write)
			0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
			0xba, 0x09, 0x00, 0x00, 0x00, // mov edx, 9
			0x0f, 0x05, // syscall
			0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, 60 (exit)
			0x31, 0xff, // xor edi, edi
			0x0f, 0x05, // syscall
		}
	case "arm64":
		machine = 0xb7
		for _, w := range []uint32{
			0xf9400be1, // ldr x1, [sp, #16] (argv[1])
			0xd2800020, // mov x0, #1
			0xd2800122, // mov x2, #9
			0xd2800808, // mov x8, #64 (write)
			0xd4000001, // svc #0
			0xd2800000, // mov x0, #0
			0xd2800ba8, // mov x8, #93 (exit)
			0xd4000001, // svc #0
		} {
			code = binary.LittleEndian.AppendUint32(code, w)
		}
	default:
		t.Fatalf("no marker for %s", arch)
	}
	const base, headers = 0x400000, 64 + 56
	le := binary.LittleEndian
	b := make([]byte, headers, headers+len(code))
	copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	le.PutUint16(b[16:], 2) // ET_EXEC
	le.PutUint16(b[18:], machine)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[24:], base+headers) // entry
	le.PutUint64(b[32:], 64)           // phoff
	le.PutUint16(b[52:], 64)           // ehsize
	le.PutUint16(b[54:], 56)           // phentsize
	le.PutUint16(b[56:], 1)            // phnum
	p := b[64:]
	le.PutUint32(p[0:], 1) // PT_LOAD
	le.PutUint32(p[4:], 5) // R X
	le.PutUint64(p[16:], base)
	le.PutUint64(p[24:], base)
	le.PutUint64(p[32:], uint64(headers+len(code)))
	le.PutUint64(p[40:], uint64(headers+len(code)))
	le.PutUint64(p[48:], 0x1000)
	return append(b, code...)
}

// sharedArgvIA32ELF is a static ia32 ELF that runs execve("/bin/true",
// ["/bin/true"], NULL) through int 0x80 and exits 77 when it returns.
func sharedArgvIA32ELF() []byte {
	const base, headers = 0x08048000, 52 + 32
	le := binary.LittleEndian
	code := []byte{
		0xb8, 0x0b, 0x00, 0x00, 0x00, // mov eax, 11 (execve)
		0xbb, 0, 0, 0, 0, // mov ebx, path
		0xb9, 0, 0, 0, 0, // mov ecx, argv
		0x31, 0xd2, // xor edx, edx
		0xcd, 0x80, // int 0x80
		0xbb, 0x4d, 0x00, 0x00, 0x00, // mov ebx, 77
		0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (exit)
		0xcd, 0x80, // int 0x80
	}
	path := uint32(base + headers + len(code))
	data := append([]byte("/bin/true"), 0, 0, 0) // 12 bytes, argv aligned
	argv := path + uint32(len(data))
	data = le.AppendUint32(data, path)
	data = le.AppendUint32(data, 0)
	le.PutUint32(code[6:], path)
	le.PutUint32(code[11:], argv)
	size := uint32(headers + len(code) + len(data))
	b := make([]byte, headers)
	copy(b, []byte{0x7f, 'E', 'L', 'F', 1, 1, 1})
	le.PutUint16(b[16:], 2) // ET_EXEC
	le.PutUint16(b[18:], 3) // EM_386
	le.PutUint32(b[20:], 1)
	le.PutUint32(b[24:], base+headers) // entry
	le.PutUint32(b[28:], 52)           // phoff
	le.PutUint16(b[40:], 52)           // ehsize
	le.PutUint16(b[42:], 32)           // phentsize
	le.PutUint16(b[44:], 1)            // phnum
	p := b[52:]
	le.PutUint32(p[0:], 1) // PT_LOAD
	le.PutUint32(p[8:], base)
	le.PutUint32(p[12:], base)
	le.PutUint32(p[16:], size)
	le.PutUint32(p[20:], size)
	le.PutUint32(p[24:], 5) // R X
	le.PutUint32(p[28:], 0x1000)
	b = append(b, code...)
	return append(b, data...)
}
