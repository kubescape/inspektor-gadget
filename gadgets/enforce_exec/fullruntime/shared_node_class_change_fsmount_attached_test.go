// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// The private procfs of a runtime exec entry (README "Live mode switch:
// kernel contract"): runc mounts a procfs with subset=pid in the container's
// PID namespace before it starts the command. Same environment as
// shared_node_class_change_live_attached_test.go. The helper is
// testdata/fsmount_seq.c.

// sharedPrivateProcfs is runc's sequence.
const sharedPrivateProcfs = ` open:proc set:subset=pid create mount`

// sharedFsmountCase runs script as an exec entry, or as a tracked task, of an
// Audit route on a node of its own, and returns the route's session, the
// census before it and the eligibility once only the init is left. In script,
// $PIDNS is the PID namespace of another process outside the host's.
func sharedFsmountCase(t *testing.T, name, script string, tracked bool) (*sharedM4Env, *BindingSession, *sharedPipeInit, SharedClassChangeEligibility, SharedClassChangeEligibility) {
	t.Helper()
	e := sharedClassChangeStart(t)
	cgroup := e.cgroup(name)
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-"+name+"-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy(name, fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	sharedM4RequireAdopted(t, e.gc, s.Inspect().RouteSlot)
	before, err := s.ClassChangeEligibility(e.ctx)
	if err != nil || !before.Eligible || before.Census.Sticky != 0 {
		t.Fatalf("eligibility before: %+v %v", before, err)
	}
	// unshare forks the namespace's init; pid_for_children names it.
	other := startSharedOutside(t, "unshare", "--pid", "--fork", "--kill-child", "/bin/sleep", "600")
	waitSharedNamespaceChange(t, other, "pid_for_children")
	script = strings.ReplaceAll(script, "$PIDNS", fmt.Sprintf("/proc/%d/ns/pid_for_children", other))
	if tracked {
		if out, code, err := init.run(e.ctx, script); err != nil || code != 0 {
			t.Fatalf("tracked %q: %q %d %v", script, out, code, err)
		}
	} else {
		cmd, _, out := startSharedEntry(t, cgroup, init, `echo $$ > "$CG/cgroup.procs" && `+script, true)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("entry %q: %v (output %q)", script, err, out())
		}
	}
	var after SharedClassChangeEligibility
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		after, err = s.ClassChangeEligibility(e.ctx)
		if err == nil && after.Census.Untracked == 0 && after.Census.Tainted == 0 {
			return e, s, init, before, after
		}
		if time.Now().After(deadline) {
			t.Fatalf("eligibility after the entry exited: %+v %v", after, err)
		}
	}
}

// TestSharedNodeClassChangeEntryFsmountAttached: an exec entry's private
// procfs is live history: once the entry is gone the switch commits. Every
// other new mount, and any mount of a tracked task, stays sticky: exactly the
// counts of the calls that are not private procfs mounts.
func TestSharedNodeClassChangeEntryFsmountAttached(t *testing.T) {
	sharedM4Fixture(t) // skips or fails before any build or probe
	seq := buildSharedHelper(t, "fsmount_seq")
	if err := sharedFsmountSettleAvailable(); err != nil {
		t.Fatalf("the settle hook is not available on this kernel: %v", err)
	}
	inPIDNS := "nsenter --pid=$PIDNS " + seq
	for _, c := range []struct {
		name, script string
		tracked      bool
		sticky       uint64 // 0: the switch commits
	}{
		{"procfs", inPIDNS + sharedPrivateProcfs, false, 0},
		{"procfs-twice", inPIDNS + sharedPrivateProcfs + sharedPrivateProcfs, false, 0},
		{"open-create-only", inPIDNS + ` open:tmpfs create`, false, 0},
		{"tmpfs", inPIDNS + ` open:tmpfs create mount`, false, 1},
		{"tmpfs-then-procfs", inPIDNS + ` open:tmpfs create mount` + sharedPrivateProcfs, false, 1},
		{"procfs-then-tmpfs", inPIDNS + sharedPrivateProcfs + ` open:tmpfs create mount`, false, 1},
		{"procfs-whole", inPIDNS + ` open:proc create mount`, false, 1},
		{"procfs-host-pid", seq + sharedPrivateProcfs, false, 1},
		{"procfs-reconfigured", inPIDNS + sharedPrivateProcfs + ` set:hidepid=0 reconf`, false, 1},
		{"procfs-moved", inPIDNS + sharedPrivateProcfs + ` move:/mnt`, false, 1},
		{"tracked-procfs", inPIDNS + sharedPrivateProcfs, true, 3}, // fsopen, fsconfig and fsmount
	} {
		t.Run(c.name, func(t *testing.T) {
			name := "fsmount-" + c.name
			e, s, init, before, after := sharedFsmountCase(t, name, c.script, c.tracked)
			t.Logf("FSMOUNT %s census %+v", c.name, after.Census)
			_, err := s.Publish(e.ctx, sharedClassChangePolicy(name, fullpolicy.Enforce))
			if c.sticky == 0 {
				if !after.Eligible || after.Census.Sticky != 0 || after.Census.TaintSequence == before.Census.TaintSequence {
					t.Fatalf("eligibility after (want the sequence moved, sticky 0): %+v", after)
				}
				if err != nil {
					t.Fatalf("Audit -> Strict: %v", err)
				}
				if got := init.smoke(t, e.ctx); got != "r0=0 r1000=126" {
					t.Fatalf("Strict verdicts after the switch: %q", got)
				}
				return
			}
			if after.Eligible || uint64(after.Census.Sticky) != c.sticky || !errors.Is(err, ErrSharedClassChangeTainted) {
				t.Fatalf("eligibility after (want sticky %d): %+v, Audit -> Strict: %v", c.sticky, after, err)
			}
		})
	}
}

// TestSharedNodeClassChangeEntryFsmountRaceAttached: two threads of one exec
// entry fsmount at the same time, one a private procfs, the other a tmpfs. A
// mark of one must never settle the other's count: sticky is exactly the
// number of tmpfs mounts. IG_FSMOUNT_RACE_ROUNDS overrides the 20000 rounds.
func TestSharedNodeClassChangeEntryFsmountRaceAttached(t *testing.T) {
	sharedM4Fixture(t) // skips or fails before any build or probe
	seq := buildSharedHelper(t, "fsmount_seq")
	rounds := uint64(20000)
	if r := os.Getenv("IG_FSMOUNT_RACE_ROUNDS"); r != "" {
		if _, err := fmt.Sscan(r, &rounds); err != nil {
			t.Fatal(err)
		}
	}
	_, _, _, _, after := sharedFsmountCase(t, "fsmount-race", fmt.Sprintf("nsenter --pid=$PIDNS %s race:%d", seq, rounds), false)
	t.Logf("FSMOUNT RACE rounds %d census %+v", rounds, after.Census)
	if uint64(after.Census.Sticky) != rounds {
		t.Fatalf("sticky %d after %d tmpfs and %d private procfs mounts, want %d", after.Census.Sticky, rounds, rounds, rounds)
	}
}

// TestSharedNodeClassChangeEntryFsmountOptionalAttached: a kernel without a
// usable mount_too_revealing starts the node without the settle program, and
// the private procfs stays sticky.
func TestSharedNodeClassChangeEntryFsmountOptionalAttached(t *testing.T) {
	sharedM4Fixture(t) // skips or fails before any build or probe
	seq := buildSharedHelper(t, "fsmount_seq")
	available := sharedFsmountSettleAvailable
	t.Cleanup(func() { sharedFsmountSettleAvailable = available })
	sharedFsmountSettleAvailable = func() error { return errors.New("injected: no traceable mount_too_revealing") }
	e, s, _, _, after := sharedFsmountCase(t, "fsmount-optional", "nsenter --pid=$PIDNS "+seq+sharedPrivateProcfs, false)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("fsmount-optional", fullpolicy.Enforce)); after.Eligible || after.Census.Sticky == 0 || !errors.Is(err, ErrSharedClassChangeTainted) {
		t.Fatalf("without the settle program (want sticky): %+v, Audit -> Strict: %v", after, err)
	}
}
