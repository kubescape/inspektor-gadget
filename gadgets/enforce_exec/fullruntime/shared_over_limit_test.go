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

// setClass rewrites the route's class in place: the same scope switches
// class (a live class change keeps the scope).
func (o *overLimitCommander) setClass(class uint32) {
	route := sharedRouteBytes(1, 0xc0, o.scope, 2, sharedTestRouteActive)
	binary.LittleEndian.PutUint32(route[56:], class)
	o.c.routes = sharedFakeMap{0: route}
}

// TestOverLimitClassSwitchArming: only a TASK refusal observed while the
// route is Audit arms the hold. A Strict refusal (that fork was denied) whose
// counter is unchanged after a switch to Audit of the same scope never holds,
// also with processes running unchecked (a runtime exec) past the window; its
// ordinary 60 s window still runs out. A new refusal after the switch holds.
// The reverse switch drops the hold, and switching back to Audit with no new
// refusal does not bring it back.
func TestOverLimitClassSwitchArming(t *testing.T) {
	t0 := time.Unix(3_000_000, 0)
	o := newOverLimitCommander(sharedClassStrict, 0x57)
	o.census = SharedClassChangeCensus{Untracked: 1}
	o.refused(3)
	if rep := o.tick(t0); !rep.refusedTaskActive || rep.overLimitHeld {
		t.Fatalf("Strict refusal: %+v, want active, not held", rep)
	}
	o.setClass(sharedClassAudit)
	if rep := o.tick(t0.Add(5 * time.Second)); rep.overLimitHeld {
		t.Fatalf("switched to Audit with no new refusal: %+v, want not held", rep)
	}
	past := t0.Add(sharedRefusalWindow + 5*time.Second)
	if rep := o.tick(past); rep.refusedTaskActive || rep.overLimitHeld {
		t.Fatalf("past the Strict refusal's window with a runtime exec: %+v, want cleared", rep)
	}
	o.refused(4) // a refusal observed while Audit
	if rep := o.tick(past.Add(5 * time.Second)); !rep.refusedTaskActive || !rep.overLimitHeld {
		t.Fatalf("an Audit refusal after the switch: %+v, want held", rep)
	}

	// Reverse: an Audit hold is dropped by a switch to Strict and does not
	// come back on a switch to Audit without a new refusal.
	r := newOverLimitCommander(sharedClassAudit, 0x58)
	r.census = SharedClassChangeCensus{Untracked: 2}
	r.refused(1)
	if rep := r.tick(t0); !rep.overLimitHeld {
		t.Fatalf("Audit refusal: %+v, want held", rep)
	}
	r.setClass(sharedClassStrict)
	if rep := r.tick(t0.Add(5 * time.Second)); rep.overLimitHeld || !rep.refusedTaskActive {
		t.Fatalf("switched to Strict: %+v, want the hold dropped, the window still active", rep)
	}
	r.setClass(sharedClassAudit)
	if rep := r.tick(t0.Add(10 * time.Second)); rep.overLimitHeld {
		t.Fatalf("back to Audit with no new refusal: %+v, want not held", rep)
	}
	if rep := r.tick(past); rep.refusedTaskActive || rep.overLimitHeld {
		t.Fatalf("past the window: %+v, want cleared", rep)
	}
}

// TestOverLimitHoldUnreadableRefusals: the hold clears only with a known,
// expired window. A tick whose refusal counter cannot be read keeps it, also
// with a readable census of 0, and so does a tick inside the window once the
// counter reads again; the first census of 0 with the window known to have
// run out clears it.
func TestOverLimitHoldUnreadableRefusals(t *testing.T) {
	o := newOverLimitCommander(sharedClassAudit, 0x59)
	t0 := time.Unix(3_000_000, 0)
	o.census = SharedClassChangeCensus{Untracked: 2}
	o.refused(1)
	if rep := o.tick(t0); !rep.overLimitHeld {
		t.Fatalf("Audit refusal: %+v, want held", rep)
	}
	roots := o.c.roots
	o.c.roots = sharedFakeMap{} // the counter cannot be read
	o.census = SharedClassChangeCensus{Iterated: 3}
	if rep := o.tick(t0.Add(5 * time.Second)); !rep.overLimitHeld || !rep.refusedTaskActive {
		t.Fatalf("refusals unreadable, census 0: %+v, want still held", rep)
	}
	o.c.roots = roots
	if rep := o.tick(t0.Add(10 * time.Second)); !rep.overLimitHeld || !rep.refusedTaskActive {
		t.Fatalf("counter readable again inside the window, census 0: %+v, want still held", rep)
	}
	o.c.roots = sharedFakeMap{}
	past := t0.Add(sharedRefusalWindow + 5*time.Second)
	if rep := o.tick(past); !rep.overLimitHeld {
		t.Fatalf("past the window, refusals unreadable: %+v, want still held", rep)
	}
	o.c.roots = roots
	if rep := o.tick(past.Add(5 * time.Second)); rep.overLimitHeld || rep.refusedTaskActive {
		t.Fatalf("past the window, counter read, census 0: %+v, want cleared", rep)
	}
}

// hookMap calls before on each lookup, then reads m: a commit that lands
// between two reads of one tick.
type hookMap struct {
	m      sharedFakeMap
	before func()
}

func (h *hookMap) LookupBytes(key interface{}) ([]byte, error) {
	if h.before != nil {
		h.before()
		h.before = nil
	}
	return h.m.LookupBytes(key)
}

// routeBytes is the route of scope with class at generation.
func (o *overLimitCommander) routeBytes(class uint32, generation uint64) []byte {
	route := sharedRouteBytes(1, 0xc0, o.scope, generation, sharedTestRouteActive)
	binary.LittleEndian.PutUint32(route[56:], class)
	return route
}

// TestOverLimitClassCommitBetweenReads: the route and the refusal counter are
// read apart, and a same-scope class change can commit between the two. A
// counter that moved is attributed to the route only when the route still
// reads the same after it; otherwise the sample is deferred without consuming
// the move. Strict read, Audit committed and an Audit refusal counted before
// the counter is read: the next tick, under Audit, sees the move and holds,
// runs the census, and stays held past the window. Audit read, Strict
// committed and a Strict refusal counted: never held.
func TestOverLimitClassCommitBetweenReads(t *testing.T) {
	t0 := time.Unix(3_000_000, 0)
	o := newOverLimitCommander(sharedClassStrict, 0x5a)
	o.census = SharedClassChangeCensus{Untracked: 1}
	o.tick(t0) // Strict, no refusal
	h := &hookMap{m: sharedFakeMap{0: sharedRootBytes(o.scope, 0, 0)}}
	h.before = func() {
		o.c.routes = sharedFakeMap{0: o.routeBytes(sharedClassAudit, 2)}
		h.m = sharedFakeMap{0: sharedRootBytes(o.scope, 1, 0)}
	}
	o.c.roots = h
	o.tick(t0.Add(5 * time.Second))
	for i := 2; i <= 13; i++ {
		o.tick(t0.Add(time.Duration(i) * 5 * time.Second))
	}
	rep, _ := o.c.leakReport(0, o.scope)
	if !rep.refusedTaskActive || !rep.overLimitHeld || o.calls == 0 {
		t.Fatalf("Audit refusal counted under a stale Strict read, 65 s later: %+v, census calls %d; want held", rep, o.calls)
	}

	r := newOverLimitCommander(sharedClassAudit, 0x5b)
	r.census = SharedClassChangeCensus{Untracked: 1}
	r.tick(t0) // Audit, no refusal
	g := &hookMap{m: sharedFakeMap{0: sharedRootBytes(r.scope, 0, 0)}}
	g.before = func() {
		r.c.routes = sharedFakeMap{0: r.routeBytes(sharedClassStrict, 2)}
		g.m = sharedFakeMap{0: sharedRootBytes(r.scope, 1, 0)}
	}
	r.c.roots = g
	// The deferred move is read one tick later, so its window ends 70 s after
	// the first read.
	for i := 1; i <= 15; i++ {
		if rep := r.tick(t0.Add(time.Duration(i) * 5 * time.Second)); rep.overLimitHeld {
			t.Fatalf("tick %d: Strict refusal counted under a stale Audit read: %+v, want never held", i, rep)
		}
	}
	if rep, _ := r.c.leakReport(0, r.scope); rep.refusedTaskActive {
		t.Fatalf("75 s after the Strict refusal: %+v, want the window run out", rep)
	}
}

// TestOverLimitDeferredTickKeepsWindows: on a tick whose TASK move is
// deferred (the route revision changed between the reads), the windows
// already running are judged by their last accepted moves: both active
// flags stay set on the deferred tick itself, the WORK count is processed
// as usual, and the hold is neither set nor cleared by it.
func TestOverLimitDeferredTickKeepsWindows(t *testing.T) {
	t0 := time.Unix(3_000_000, 0)
	o := newOverLimitCommander(sharedClassStrict, 0x5c)
	o.c.roots = sharedFakeMap{0: sharedRootBytes(o.scope, 1, 1)}
	if rep := o.tick(t0); !rep.refusedTaskActive || !rep.refusedWorkActive {
		t.Fatalf("TASK and WORK refused: %+v, want both active", rep)
	}
	h := &hookMap{m: sharedFakeMap{0: sharedRootBytes(o.scope, 1, 1)}}
	h.before = func() {
		o.c.routes = sharedFakeMap{0: o.routeBytes(sharedClassStrict, 2)}
		h.m = sharedFakeMap{0: sharedRootBytes(o.scope, 2, 1)}
	}
	o.c.roots = h
	if rep := o.tick(t0.Add(5 * time.Second)); !rep.refusedTaskActive || !rep.refusedWorkActive {
		t.Fatalf("deferred tick: %+v, want both windows still active", rep)
	}
	if w := o.c.leaks[0]; w.taskPrev != 1 || w.workPrev != 1 || !w.taskAt.Equal(t0) || !w.workAt.Equal(t0) {
		t.Fatalf("deferred tick: taskPrev %d at %v, workPrev %d at %v; want 1 at t0, 1 at t0", w.taskPrev, w.taskAt, w.workPrev, w.workAt)
	}
	if rep := o.tick(t0.Add(10 * time.Second)); !rep.refusedTaskActive || o.c.leaks[0].taskPrev != 2 {
		t.Fatalf("next tick: %+v taskPrev %d, want the move taken", rep, o.c.leaks[0].taskPrev)
	}
	// WORK moved on the deferred tick: it is taken there.
	w := newOverLimitCommander(sharedClassStrict, 0x5d)
	w.c.roots = sharedFakeMap{0: sharedRootBytes(w.scope, 1, 1)}
	w.tick(t0)
	hw := &hookMap{m: sharedFakeMap{0: sharedRootBytes(w.scope, 1, 1)}}
	hw.before = func() {
		w.c.routes = sharedFakeMap{0: w.routeBytes(sharedClassStrict, 2)}
		hw.m = sharedFakeMap{0: sharedRootBytes(w.scope, 2, 2)}
	}
	w.c.roots = hw
	w.tick(t0.Add(5 * time.Second))
	if l := w.c.leaks[0]; l.workPrev != 2 || !l.workAt.Equal(t0.Add(5*time.Second)) || l.taskPrev != 1 {
		t.Fatalf("WORK move on the deferred tick: workPrev %d at %v taskPrev %d, want 2 at t0+5s, 1", l.workPrev, l.workAt, l.taskPrev)
	}

	// Audit: the deferred tick does not set the hold ...
	a := newOverLimitCommander(sharedClassAudit, 0x5e)
	a.census = SharedClassChangeCensus{Untracked: 1}
	a.tick(t0)
	ha := &hookMap{m: sharedFakeMap{0: sharedRootBytes(a.scope, 0, 0)}}
	ha.before = func() {
		a.c.routes = sharedFakeMap{0: a.routeBytes(sharedClassAudit, 2)}
		ha.m = sharedFakeMap{0: sharedRootBytes(a.scope, 1, 0)}
	}
	a.c.roots = ha
	if rep := a.tick(t0.Add(5 * time.Second)); rep.overLimitHeld {
		t.Fatalf("deferred Audit refusal: %+v, want not held yet", rep)
	}
	if rep := a.tick(t0.Add(10 * time.Second)); !rep.overLimitHeld {
		t.Fatalf("next tick: %+v, want held", rep)
	}
	// ... nor clear it: past the window with a census of 0 and a deferred move.
	a.census = SharedClassChangeCensus{Iterated: 3}
	past := t0.Add(10*time.Second + sharedRefusalWindow + 5*time.Second)
	hb := &hookMap{m: sharedFakeMap{0: sharedRootBytes(a.scope, 1, 0)}}
	hb.before = func() {
		a.c.routes = sharedFakeMap{0: a.routeBytes(sharedClassAudit, 3)}
		hb.m = sharedFakeMap{0: sharedRootBytes(a.scope, 2, 0)}
	}
	a.c.roots = hb
	if rep := a.tick(past); !rep.overLimitHeld {
		t.Fatalf("deferred tick past the window, census 0: %+v, want still held", rep)
	}
}
