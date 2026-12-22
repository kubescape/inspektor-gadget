// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// sharedStallForkload forks at RATE per second for SECONDS, each child exits
// at once and is waited for, and prints the forks and the refused ones.
const sharedStallForkload = `import os, sys, time
rate, dur = int(sys.argv[1]), float(sys.argv[2])
n = ok = bad = 0
errs = {}
t0 = time.monotonic()
while True:
    now = time.monotonic() - t0
    if now >= dur:
        break
    while n < int(now * rate):
        n += 1
        try:
            pid = os.fork()
        except OSError as e:
            bad += 1
            errs[e.errno] = errs.get(e.errno, 0) + 1
            continue
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        ok += 1
    time.sleep(0.001)
print("forks=%d ok=%d refused=%d errnos=%s" % (n, ok, bad, sorted(errs.items())))
`

// sharedStallHold fills the container's own TASK share with sleepers while
// the node runs (R1 refusals: its own limit), waits for the parent to stop
// the node, then forks LATE more while it is stopped (R2 refusals), and
// prints both.
const sharedStallHold = `import os, sys, time
hold, late, wait = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
kids = []
def fork(n):
    bad = 0
    for _ in range(n):
        try:
            pid = os.fork()
        except OSError:
            bad += 1
            continue
        if pid == 0:
            time.sleep(60)
            os._exit(0)
        kids.append(pid)
    return bad
r1 = fork(hold)
sys.stdout.write("held\n"); sys.stdout.flush()
time.sleep(wait)
r2 = fork(late)
for pid in kids:
    os.kill(pid, 9)
for pid in kids:
    os.waitpid(pid, 0)
print("r1=%d r2=%d" % (r1, r2))
`

const (
	sharedStallHoldN = 140
	sharedStallLateN = 20
	sharedStallRate  = 190
	sharedStallLoad  = 9 * time.Second
	sharedStallPause = 3 * time.Second
	// The pause starts this long after the load: the slots are in steady
	// state by then.
	sharedStallWarmup = 2 * time.Second
)

var sharedStallHoldResult = regexp.MustCompile(`STALL-CHILD HOLD-RESULT r1=(\d+) r2=(\d+) refused-task=(\d+) stalled-task=(\d+)`)

var sharedStallResult = regexp.MustCompile(`STALL-CHILD RESULT forks=(\d+) ok=(\d+) refused=(\d+) .*refused-task=(\d+) stalled-task=(\d+) refused-work=(\d+) stalled-work=(\d+)`)

// TestSharedProductNodeStallAttached: a Strict container forking 190 times a
// second loses no fork while the whole node process is stopped (SIGSTOP)
// for 3 s. The node runs in a child process of this test (the node agent
// stopped: its reaper and every other goroutine stop with it); the fork load
// runs in the bound container's init, which keeps running. Each child exits
// at once, so the container never holds more than a few live tasks: a
// refused fork can only be a slot that waited for the stopped reaper.
// Product build, root on a kernel the product gate admits, the environment
// of TestSharedProductNodeReadyAttached (IG_SHARED_PRODUCT_CGROUP_A only) and
// python3. A manual VM test: CI has no BPF LSM runners.
func TestSharedProductNodeStallAttached(t *testing.T) {
	if os.Getenv("IG_SHARED_PRODUCT_STALL_CHILD") == "1" {
		sharedProductStallChild(t)
		return
	}
	sharedProductAttachedEnv(t)
	cgroup := os.Getenv("IG_SHARED_PRODUCT_CGROUP_A")
	if !strings.HasPrefix(filepath.Base(cgroup), "ig-product-load-") {
		t.Fatal("a dedicated ig-product-load-* cgroup required (IG_SHARED_PRODUCT_CGROUP_A)")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSharedProductNodeStallAttached$", "-test.v")
	cmd.Env = append(os.Environ(), "IG_SHARED_PRODUCT_STALL_CHILD=1")
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	lines := bufio.NewScanner(out)
	var result, hold []string
	for lines.Scan() {
		line := lines.Text()
		t.Log(line)
		switch {
		case strings.HasPrefix(line, "STALL-CHILD LOAD"):
			time.Sleep(sharedStallWarmup)
			if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
				t.Fatalf("SIGSTOP the node: %v", err)
			}
			stopped := time.Now()
			time.Sleep(sharedStallPause)
			if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
				t.Fatalf("SIGCONT the node: %v", err)
			}
			t.Logf("node process stopped for %s", time.Since(stopped).Round(time.Millisecond))
		case strings.HasPrefix(line, "STALL-CHILD RESULT"):
			result = sharedStallResult.FindStringSubmatch(line)
		case strings.HasPrefix(line, "STALL-CHILD HOLD "):
			// The share is full; stop the node before the late forks.
			time.Sleep(sharedStallWarmup / 2)
			if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
				t.Fatalf("SIGSTOP the node: %v", err)
			}
			time.Sleep(sharedStallPause)
			if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
				t.Fatalf("SIGCONT the node: %v", err)
			}
		case strings.HasPrefix(line, "STALL-CHILD HOLD-RESULT"):
			hold = sharedStallHoldResult.FindStringSubmatch(line)
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("node child: %v", err)
	}
	if result == nil {
		t.Fatal("the node child reported no result")
	}
	n := make([]uint64, len(result))
	for i := 1; i < len(result); i++ {
		n[i], _ = strconv.ParseUint(result[i], 10, 64)
	}
	forks, refused := n[1], n[3]
	if want := uint64(sharedStallRate * sharedStallLoad / time.Second); forks < want*9/10 {
		t.Fatalf("%d forks, want about %d: the load did not run at %d/s", forks, want, sharedStallRate)
	}
	if refused != 0 {
		t.Fatalf("%d of %d forks refused while the node was stopped for %s (own-limit refusals: TASK %d, of them %d while the reaper was stalled)",
			refused, forks, sharedStallPause, n[4], n[5])
	}
	// Attribution: own-limit refusals made while the node runs are the
	// container's own; the ones made while it is stopped are counted
	// stalled (a node fault), judged by BPF at each refusal.
	if hold == nil {
		t.Fatal("the node child reported no hold result")
	}
	h := make([]uint64, len(hold))
	for i := 1; i < len(hold); i++ {
		h[i], _ = strconv.ParseUint(hold[i], 10, 64)
	}
	r1, r2, refusedTask, stalledTask := h[1], h[2], h[3], h[4]
	t.Logf("hold: %d refused while the node ran, %d while it was stopped; TASK refusals +%d, stalled +%d", r1, r2, refusedTask, stalledTask)
	if r1 == 0 || r2 != sharedStallLateN || refusedTask != r1+r2 || stalledTask != r2 {
		t.Fatalf("hold: r1=%d r2=%d refused-task=+%d stalled-task=+%d; want r1 > 0, r2 = %d, refused-task = r1 + r2, stalled-task = r2",
			r1, r2, refusedTask, stalledTask, sharedStallLateN)
	}
}

// sharedProductStallChild is the node process of TestSharedProductNodeStallAttached.
func sharedProductStallChild(t *testing.T) {
	layout, image, profile := sharedProductAttachedEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	host, gcOf := sharedProductHost(t, layout, image)
	node, err := StartNode(WithSharedNodeHost(ctx, host), SharedNodeConfig{Profile: profile, ABI3Development: true, Image: image, ProductObjectSHA256: sharedProductAttachedObject(t)})
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	defer func() { _ = node.StopNode(context.WithoutCancel(ctx)) }()
	init := startSharedPipeInit(t, os.Getenv("IG_SHARED_PRODUCT_CGROUP_A"), "ig-product-load-init-a")
	a, err := node.Bind(ctx, SharedBindingConfig{CgroupID: init.ino, InitHostPID: uint32(init.cmd.Process.Pid), Acquire: init.acquire})
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if _, err := a.Publish(ctx, SharedBindingPolicy{Source: sharedM4Policy("stall-a", "1", fullpolicy.Enforce, fullpolicy.Deny), Container: "a"}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if err := a.Inspect().Protected(1); err != nil {
		t.Fatalf("binding contract: %v", err)
	}
	exitBefore, err := node.host.live.exit.read()
	if err != nil {
		t.Fatalf("exit credit witness: %v", err)
	}
	script := filepath.Join(t.TempDir(), "forkload.py")
	if err := os.WriteFile(script, []byte(sharedStallForkload), 0o644); err != nil {
		t.Fatal(err)
	}
	fmt.Println("STALL-CHILD LOAD")
	out, code, err := init.run(ctx, fmt.Sprintf("python3 %s %d %d", script, sharedStallRate, int(sharedStallLoad/time.Second)))
	if err != nil || code != 0 {
		t.Fatalf("fork load: exit %d %v: %s", code, err, out)
	}
	// Let the reaper catch up before reading the binding status.
	time.Sleep(time.Second)
	exitAfter, err := node.host.live.exit.read()
	if err != nil {
		t.Fatalf("exit credit witness: %v", err)
	}
	v, err := ExitCredit(exitBefore, exitAfter, node.host.live.exit.capacity)
	if err != nil {
		t.Fatalf("exit credit: %v", err)
	}
	degraded := node.Degraded(gcOf())
	fmt.Printf("STALL-CHILD EXIT %s\n", v)
	fmt.Printf("STALL-CHILD DEGRADED %v\n", degraded)
	s := a.Inspect()
	fmt.Printf("STALL-CHILD RESULT %s refused-task=%d stalled-task=%d refused-work=%d stalled-work=%d\n",
		strings.TrimSpace(out), s.RefusedTask, s.StalledTask, s.RefusedWork, s.StalledWork)

	hold := filepath.Join(filepath.Dir(script), "hold.py")
	if err := os.WriteFile(hold, []byte(sharedStallHold), 0o644); err != nil {
		t.Fatal(err)
	}
	before := a.Inspect()
	// "held" is printed by the script; the parent stops the node when it
	// reads STALL-CHILD HOLD, so the late forks fall in the stop.
	fmt.Println("STALL-CHILD HOLD start")
	out, code, err = init.run(ctx, fmt.Sprintf("python3 %s %d %d %.1f | tail -n 1", hold, sharedStallHoldN, sharedStallLateN,
		(sharedStallWarmup/2+sharedStallPause/2).Seconds()))
	if err != nil || code != 0 {
		t.Fatalf("hold: exit %d %v: %s", code, err, out)
	}
	time.Sleep(time.Second)
	after := a.Inspect()
	fmt.Printf("STALL-CHILD HOLD-RESULT %s refused-task=%d stalled-task=%d\n", strings.TrimSpace(out),
		after.RefusedTask-before.RefusedTask, after.StalledTask-before.StalledTask)
	// Checked after both results are out, so the parent still reports the
	// refusals: the load returned credits in BPF with no slow path or
	// fault, and left the node healthy (the hold part refuses on purpose).
	if degraded != nil || v.SlowPath != 0 || v.Faults != 0 || v.TaskSyncReturned() == 0 {
		t.Fatalf("fork load: exit credit %s, node degraded %v; want credits returned in BPF, no slow path or fault, not Degraded", v, degraded)
	}
}
