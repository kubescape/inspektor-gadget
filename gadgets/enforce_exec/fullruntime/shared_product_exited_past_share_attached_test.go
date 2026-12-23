// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestExitedPastTombstoneShareAttached: an Audit container forks more
// children than its exit-tombstone share and its TASK share together
// (IG_ZOMBIE_CHILDREN, default 4096 + 128 + 16 for the 128 profile) and does
// not reap them. Past the tombstone share each exited child keeps its TASK
// charge, so the binding reports them as Unreaped, also well past the 60 s
// refusal window; the container's cgroup.threads lists none of them. Once the
// parent reaps them, Unreaped returns to 0 and the TASK use to its value
// before the forks (the parent's own). Environment as
// for TestAnchorRootUserNSAttached.
func TestExitedPastTombstoneShareAttached(t *testing.T) {
	children := envInt(t, "IG_ZOMBIE_CHILDREN", 4096+128+16)
	e := anchorRootStart(t)
	id, err := anchorRootDocker("run", "-d", "--tmpfs", "/w:exec,mode=755", e.image, "/h/k", "zombies", "/w/go", "/w/stop", strconv.Itoa(children))
	if err != nil {
		t.Fatalf("docker run: %s: %v", id, err)
	}
	c := &anchorRootContainer{id: id}
	t.Cleanup(c.kill)
	if err := c.locate(); err != nil {
		t.Fatal(err)
	}
	waitLog := func(what string, within time.Duration) string {
		t.Helper()
		for deadline := time.Now().Add(within); ; time.Sleep(20 * time.Millisecond) {
			logs, _ := anchorRootDocker("logs", id)
			if strings.Contains(logs, what) {
				return logs
			}
			if time.Now().After(deadline) {
				t.Fatalf("container %s: no %q in %s: %s", id, what, within, logs)
			}
		}
	}
	waitLog("READY", 20*time.Second)
	s, err := e.bind(c)
	if err != nil {
		t.Fatal(err)
	}
	policy := SharedBindingPolicy{Source: sharedM4Policy("exited-past-share", "1", fullpolicy.Audit, fullpolicy.Allow), Container: "c"}
	if _, err := s.Publish(e.ctx, policy); err != nil {
		t.Fatalf("publish: %v", err)
	}
	touch := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fmt.Sprintf("/proc/%d/root", c.pid), "w", name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The parent's own TASK, once a leak tick has read the account.
	var before uint64
	for deadline := time.Now().Add(20 * time.Second); before == 0; time.Sleep(time.Second) {
		if before = s.Inspect().TaskUsed; before == 0 && time.Now().After(deadline) {
			t.Fatalf("no TASK use read for the parent: %+v", s.Inspect())
		}
	}
	touch("go")
	logs := waitLog("ZOMBIES ok=", 120*time.Second)
	if !strings.Contains(logs, fmt.Sprintf("ZOMBIES ok=%d fail=0", children)) {
		t.Fatalf("forks refused: %s", logs)
	}
	forked := time.Now()
	// Within a few leak ticks the exited children holding a TASK charge are
	// reported Unreaped (at most the TASK use).
	var st SharedBindingStatus
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
		st = s.Inspect()
		if st.Unreaped > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no Unreaped %s after %d unreaped children: %+v", time.Since(forked).Round(time.Second), children, st)
		}
	}
	if st.Unreaped > st.TaskUsed {
		t.Fatalf("Unreaped %d above the TASK use %d: %+v", st.Unreaped, st.TaskUsed, st)
	}
	t.Logf("reported %s after the forks: Unreaped %d, TaskUsed %d of %d", time.Since(forked).Round(time.Second), st.Unreaped, st.TaskUsed, st.TaskLimit)
	// The class-change census reads cgroup.threads: the zombies are not in it.
	raw, err := os.ReadFile(filepath.Join(c.cgroup, "cgroup.threads"))
	if err != nil {
		t.Fatal(err)
	}
	if threads := strings.Fields(string(raw)); len(threads) != 1 {
		t.Fatalf("cgroup.threads lists %d threads with %d zombies, want 1 (the parent): %v", len(threads), children, threads)
	}
	// Well past the refusal window, the children still unreaped.
	for time.Since(forked) < sharedRefusalWindow+15*time.Second {
		time.Sleep(time.Second)
		if st = s.Inspect(); st.Unreaped == 0 {
			t.Fatalf("Unreaped cleared %s after the forks while the children are unreaped: %+v", time.Since(forked).Round(time.Second), st)
		}
	}
	held, err := e.node.HeldLeaks()
	if err != nil || len(held) != 1 || held[0].Unreaped != st.Unreaped || held[0].Suspected != 0 {
		t.Fatalf("HeldLeaks %+v (%v), want one binding with %d unreaped and none suspected", held, err, st.Unreaped)
	}
	t.Logf("held %s after the forks: %+v; node Ready %v Degraded %v", time.Since(forked).Round(time.Second), st, e.node.Ready(e.gc()), e.node.Degraded(e.gc()))
	touch("stop")
	logs = waitLog("ZOMBIES reaped=", 60*time.Second)
	if !strings.Contains(logs, fmt.Sprintf("ZOMBIES reaped=%d", children)) {
		t.Fatalf("not every child reaped: %s", logs)
	}
	reaped := time.Now()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
		if st = s.Inspect(); st.Unreaped == 0 && st.TaskUsed == before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("30 s after the reap: %+v, want Unreaped 0 and TaskUsed %d (before the forks)", st, before)
		}
	}
	t.Logf("cleared %s after the reap; node Ready %v", time.Since(reaped).Round(time.Second), e.node.Ready(e.gc()))
}
