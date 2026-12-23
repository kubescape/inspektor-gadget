// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestTaskSyncPendingAttached: Strict containers run short-lived execs as
// fast as fork and exec allow on the product node. A synchronous TASK return
// that does not finish in BPF (task-sync-pending) leaves the credit to the
// reaper: the node is Degraded until the reaper returns it, never NotReady,
// the reaper quarantines nothing, no exec fails, and once the load stops the
// credit-at-exit Degraded clears. The test runs until IG_TASK_SYNC_PENDING
// (default 3) pending returns were counted, at most IG_TASK_SYNC_MAX (default
// 10m), and fails when none was counted (the case was not exercised). It
// logs the longest time the reaper saw a charge late (ReaperStats.MaxLate).
// The streams (IG_TASK_SYNC_STREAMS, default 2: the bindings of the product
// profile) run the helper's execs mode with no pause. Environment as for
// TestAnchorRootUserNSAttached.
func TestTaskSyncPendingAttached(t *testing.T) {
	want := envInt(t, "IG_TASK_SYNC_PENDING", 3)
	streams := envInt(t, "IG_TASK_SYNC_STREAMS", 2)
	limit := 10 * time.Minute
	if v := os.Getenv("IG_TASK_SYNC_MAX"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatalf("IG_TASK_SYNC_MAX: %v", err)
		}
		limit = d
	}
	e := anchorRootStart(t)
	credit := func() [ExitCreditCounters]uint64 {
		t.Helper()
		var out [ExitCreditCounters]uint64
		m := e.mapOf("opaque_real_exit_credit")
		for i := range out {
			if err := m.Lookup(uint32(i), &out[i]); err != nil {
				t.Fatalf("opaque_real_exit_credit[%d]: %v", i, err)
			}
		}
		return out
	}
	var cs []*anchorRootContainer
	for i := range streams {
		id, err := anchorRootDocker("run", "-d", "--tmpfs", "/w:exec,mode=755", e.image, "/h/k", "execs", "/w/go", "/w/stop", "0")
		if err != nil {
			t.Fatalf("docker run: %s: %v", id, err)
		}
		c := &anchorRootContainer{id: id}
		t.Cleanup(c.kill)
		if err := c.locate(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if logs, _ := anchorRootDocker("logs", id); strings.Contains(logs, "READY") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("container %s not ready", id)
			}
		}
		s, err := e.bind(c)
		if err != nil {
			t.Fatal(err)
		}
		policy := SharedBindingPolicy{Source: sharedM4Policy("task-sync-"+strconv.Itoa(i), "1", fullpolicy.Enforce, fullpolicy.Allow), Container: "c"}
		if _, err := s.Publish(e.ctx, policy); err != nil {
			t.Fatalf("stream %d adoption: %v", i, err)
		}
		cs = append(cs, c)
	}
	touch := func(name string) {
		t.Helper()
		for _, c := range cs {
			if err := os.WriteFile(filepath.Join(fmt.Sprintf("/proc/%d/root", c.pid), "w", name), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	base := credit()
	touch("go")
	start := time.Now()
	var pending uint64
	notReady, degradedSeen := 0, 0
	for pending < uint64(want) && time.Since(start) < limit {
		time.Sleep(100 * time.Millisecond)
		pending = credit()[ExitCreditTaskSyncPending] - base[ExitCreditTaskSyncPending]
		if err := e.node.Ready(e.gc()); err != nil {
			notReady++
			if notReady == 1 {
				t.Errorf("NotReady at %s, pending %d: %v", time.Since(start).Round(time.Millisecond), pending, err)
			}
		}
		if err := e.node.Degraded(e.gc()); err != nil && strings.Contains(err.Error(), "left to the reaper") {
			degradedSeen++
		}
	}
	touch("stop")
	re := regexp.MustCompile(`EXECS ok=(\d+) fail=(\d+)`)
	total := 0
	for _, c := range cs {
		for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			logs, _ := anchorRootDocker("logs", c.id)
			if m := re.FindStringSubmatch(logs); m != nil {
				ok, _ := strconv.Atoi(m[1])
				fail, _ := strconv.Atoi(m[2])
				total += ok
				if fail != 0 {
					t.Errorf("container %s: %d execs failed (%d ok)", c.id, fail, ok)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("container %s: no EXECS line", c.id)
			}
		}
	}
	elapsed := time.Since(start)
	stats, err := e.node.liveReaperStats()
	if err != nil {
		t.Fatalf("reaper stats: %v", err)
	}
	t.Logf("task-sync: %d pending in %s, %d execs (%.0f/s), NotReady polls %d, pending-return Degraded polls %d, max late %s, reaper %s",
		pending, elapsed.Round(time.Second), total, float64(total)/elapsed.Seconds(), notReady, degradedSeen, stats.MaxLate, stats)
	if pending == 0 {
		t.Fatalf("not exercised: no task-sync-pending in %s", elapsed.Round(time.Second))
	}
	if stats.Faulted != 0 {
		t.Errorf("reaper quarantined %d charge(s): %v", stats.Faulted, e.node.liveReaperFaults())
	}
	// Idle now: the credit comes back and the window closes.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		err := e.node.Degraded(e.gc())
		if err == nil || !strings.Contains(err.Error(), "left to the reaper") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending-return Degraded did not clear 10s after the load stopped: %v", err)
		}
	}
	if err := e.node.Ready(e.gc()); err != nil {
		t.Errorf("Ready after the load: %v", err)
	}
}

func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		t.Fatalf("%s=%q: want a positive integer", name, v)
	}
	return n
}

// liveReaperStats reads the live product reaper's counters (tests).
func (n *NodeEnforcer) liveReaperStats() (ReaperStats, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.host == nil || n.host.live == nil || n.host.live.reaper == nil {
		return ReaperStats{}, errors.New("no live reaper")
	}
	return n.host.live.reaper.reaper.Stats()
}

// liveReaperFaults lists the live product reaper's quarantined charges (tests).
func (n *NodeEnforcer) liveReaperFaults() []ReapFault {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.host == nil || n.host.live == nil || n.host.live.reaper == nil {
		return nil
	}
	return n.host.live.reaper.reaper.Faults()
}
