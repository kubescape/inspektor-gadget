// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// overLimitCommander is slot 0 with an ACTIVE route of class and scope, a
// readable root and accounts, and a stubbed census. census returns the
// stubbed result; calls counts its runs.
type overLimitCommander struct {
	c      *productCommander
	census SharedClassChangeCensus
	err    error
	calls  int
	scope  uint64
}

func newOverLimitCommander(class uint32, scope uint64) *overLimitCommander {
	o := &overLimitCommander{scope: scope}
	c := sharedLeakTestCommander()
	c.profile.Bindings = 1
	c.classChange = true
	route := sharedRouteBytes(1, 0xc0, scope, 1, sharedTestRouteActive)
	binary.LittleEndian.PutUint32(route[56:], class)
	c.routes = sharedFakeMap{0: route}
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 4, 0, 0, scope)}
	c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)}
	c.overLimitCensus = func(_ context.Context, slot uint32, cgroup uint64) (SharedClassChangeCensus, error) {
		o.calls++
		if slot != 0 || cgroup != 0xc0 {
			return SharedClassChangeCensus{}, fmt.Errorf("census of slot %d cgroup %#x", slot, cgroup)
		}
		return o.census, o.err
	}
	o.c = c
	return o
}

func (o *overLimitCommander) refused(n uint64) {
	o.c.roots = sharedFakeMap{0: sharedRootBytes(o.scope, n, 0)}
}

func (o *overLimitCommander) tick(at time.Time) sharedLeakReport {
	o.c.runLeakChecks(context.Background(), at)
	rep, _ := o.c.leakReport(0, o.scope)
	return rep
}

// TestOverLimitHoldPastWindow: an Audit route that was refused stays at its
// TASK own-limit past the refusal window while the census counts processes
// running unchecked, clears at the first readable census of 0 after the
// window, and a runtime exec alone after that (Untracked again, no refusal)
// does not set it again: the latch went with the hold.
func TestOverLimitHoldPastWindow(t *testing.T) {
	o := newOverLimitCommander(sharedClassAudit, 0x51)
	t0 := time.Unix(3_000_000, 0)
	o.census = SharedClassChangeCensus{Untracked: 2}
	o.refused(3)
	if rep := o.tick(t0); !rep.refusedTaskActive || !rep.overLimitHeld || !rep.overLimitKnown || rep.overLimitRunning != 2 {
		t.Fatalf("at the refusal: %+v, want active, held, known 2", rep)
	}
	past := t0.Add(sharedRefusalWindow + time.Second)
	if rep := o.tick(past); !rep.refusedTaskActive || !rep.overLimitHeld || rep.overLimitRunning != 2 {
		t.Fatalf("past the window with 2 unchecked: %+v, want still active", rep)
	}
	o.census = SharedClassChangeCensus{Untracked: 0, Iterated: 3}
	if rep := o.tick(past.Add(5 * time.Second)); rep.refusedTaskActive || rep.overLimitHeld {
		t.Fatalf("census 0 past the window: %+v, want cleared", rep)
	}
	o.census = SharedClassChangeCensus{Untracked: 1} // a runtime exec shell, no refusal
	calls := o.calls
	if rep := o.tick(past.Add(10 * time.Second)); rep.refusedTaskActive || rep.overLimitHeld {
		t.Fatalf("a runtime exec after the clear: %+v, want not held", rep)
	}
	if o.calls != calls {
		t.Fatalf("census ran %d times with no hold, want 0", o.calls-calls)
	}
	// A new refusal sets it again.
	o.refused(4)
	if rep := o.tick(past.Add(15 * time.Second)); !rep.refusedTaskActive || !rep.overLimitHeld {
		t.Fatalf("a new refusal: %+v, want held", rep)
	}
}

// TestOverLimitHoldUnknownKeeps: a census that cannot be read (an error, the
// route's Audit history unknown, an image without the census) keeps the hold
// with the count unknown, never 0; a later readable census of 0 clears it.
func TestOverLimitHoldUnknownKeeps(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		noCensus bool
	}{
		"error":     {err: fmt.Errorf("census: %w", ErrSharedRetryableRefusal)},
		"unstamped": {err: fmt.Errorf("census: misses 1: %w", ErrSharedClassChangeUnstamped)},
		"no census": {noCensus: true},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOverLimitCommander(sharedClassAudit, 0x52)
			t0 := time.Unix(3_000_000, 0)
			o.refused(1)
			o.tick(t0)
			o.err = tc.err
			if tc.noCensus {
				o.c.classChange = false
				o.c.overLimitCensus = nil // the real census: no class change in the image
			}
			for i := 1; i <= 3; i++ {
				rep := o.tick(t0.Add(sharedRefusalWindow + time.Duration(i)*time.Second))
				if !rep.refusedTaskActive || !rep.overLimitHeld || rep.overLimitKnown {
					t.Fatalf("tick %d unreadable: %+v, want held with the count unknown", i, rep)
				}
			}
			if tc.noCensus {
				return // stays held while the image has no census
			}
			o.err, o.census = nil, SharedClassChangeCensus{}
			if rep := o.tick(t0.Add(sharedRefusalWindow + 10*time.Second)); rep.refusedTaskActive || rep.overLimitHeld {
				t.Fatalf("readable 0 after unknown: %+v, want cleared", rep)
			}
		})
	}
}

// TestOverLimitHoldCountsUnreadable: a task whose key does not match this
// route (a reused task address) counts as unchecked.
func TestOverLimitHoldCountsUnreadable(t *testing.T) {
	o := newOverLimitCommander(sharedClassAudit, 0x53)
	t0 := time.Unix(3_000_000, 0)
	o.refused(1)
	o.tick(t0)
	o.census = SharedClassChangeCensus{Unreadable: 1}
	if rep := o.tick(t0.Add(sharedRefusalWindow + time.Second)); !rep.overLimitHeld || rep.overLimitRunning != 1 {
		t.Fatalf("one unreadable: %+v, want held, 1", rep)
	}
}

// TestOverLimitStrictUnchanged: a Strict route clears 60 s after its last
// refusal as before, whatever a census would say, and never runs it.
func TestOverLimitStrictUnchanged(t *testing.T) {
	o := newOverLimitCommander(sharedClassStrict, 0x54)
	o.census = SharedClassChangeCensus{Untracked: 5}
	t0 := time.Unix(3_000_000, 0)
	o.refused(2)
	if rep := o.tick(t0); !rep.refusedTaskActive || rep.overLimitHeld {
		t.Fatalf("Strict at the refusal: %+v", rep)
	}
	if rep := o.tick(t0.Add(sharedRefusalWindow + time.Second)); rep.refusedTaskActive || rep.overLimitHeld {
		t.Fatalf("Strict past the window: %+v, want cleared", rep)
	}
	if o.calls != 0 {
		t.Fatalf("census ran %d times on a Strict route", o.calls)
	}
}

// TestOverLimitNoRefusalNoCensus: an Audit route never refused runs no
// census and holds nothing.
func TestOverLimitNoRefusalNoCensus(t *testing.T) {
	o := newOverLimitCommander(sharedClassAudit, 0x55)
	o.census = SharedClassChangeCensus{Untracked: 1}
	t0 := time.Unix(3_000_000, 0)
	for i := 0; i < 3; i++ {
		if rep := o.tick(t0.Add(time.Duration(i) * sharedLeakPollInterval)); rep.overLimitHeld || rep.refusedTaskActive {
			t.Fatalf("tick %d: %+v, want nothing held", i, rep)
		}
	}
	if o.calls != 0 {
		t.Fatalf("census ran %d times with no refusal", o.calls)
	}
}

// TestOverLimitNewScopeDropsHold: a new container on the slot (another
// scope) does not inherit the hold.
func TestOverLimitNewScopeDropsHold(t *testing.T) {
	o := newOverLimitCommander(sharedClassAudit, 0x56)
	t0 := time.Unix(3_000_000, 0)
	o.census = SharedClassChangeCensus{Untracked: 2}
	o.refused(1)
	o.tick(t0)
	o2 := newOverLimitCommander(sharedClassAudit, 0x57)
	o.c.routes, o.c.taskAccounts, o.c.workAccounts = o2.c.routes, o2.c.taskAccounts, o2.c.workAccounts
	o.scope = 0x57
	o.refused(0)
	if rep := o.tick(t0.Add(sharedRefusalWindow + time.Second)); rep.overLimitHeld || rep.refusedTaskActive {
		t.Fatalf("new scope: %+v, want no hold", rep)
	}
}
