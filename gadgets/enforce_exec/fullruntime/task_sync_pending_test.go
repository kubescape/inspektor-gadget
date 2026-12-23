// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncPendingCredit is a sharedLiveExitCredit whose witness reports pending
// task-sync-pending returns and whose reaper reports stats (an error: the
// reaper is unreadable).
type syncPendingCredit struct {
	pending  uint64
	stats    ReaperStats
	statsErr error
	e        *sharedLiveExitCredit
}

func newSyncPendingCredit() *syncPendingCredit {
	c := &syncPendingCredit{}
	base := [ExitCreditCounters]uint64{ExitCreditInserted: 5}
	clk := time.Unix(1_000_000, 0)
	c.e = &sharedLiveExitCredit{
		capacity: 8192, baseline: base,
		read: func() ([ExitCreditCounters]uint64, error) {
			now := base
			now[ExitCreditTaskSyncPending] += c.pending
			return now, nil
		},
		now:   func() time.Time { return clk },
		sweep: func() (ReaperStats, error) { return c.stats, c.statsErr },
	}
	return c
}

// sweepDone completes one sweep, as Reaper.sweepOnce records it.
func (c *syncPendingCredit) sweepDone(clean bool) {
	c.stats.SweepGen++
	c.stats.SweepClean = clean
	if clean {
		c.stats.LastCleanGen = c.stats.SweepGen
	}
}

// TestSharedExitCreditSyncPendingWindow: a pending synchronous TASK return is
// a windowed Degraded, never a sticky NotReady. The window opens at the check
// that sees the count rise and closes at a check that finds a completed clean
// reaper sweep that started after it (LastCleanGen two sweep generations
// later), also when a later sweep was not clean; unclean sweeps alone, an
// unreadable reaper or a sweep still running at the rise keep it open, and a
// later rise re-opens it. A hard cause in the same window is NotReady.
func TestSharedExitCreditSyncPendingWindow(t *testing.T) {
	c := newSyncPendingCredit()
	degraded := func(what string, want bool) {
		t.Helper()
		err := c.e.check()
		if err != nil && !errors.Is(err, ErrSharedExitCreditDegraded) {
			t.Fatalf("%s: %v, want a Degraded or nil, never NotReady", what, err)
		}
		if (err != nil) != want {
			t.Fatalf("%s: Degraded %v (%v), want %v", what, err != nil, err, want)
		}
		if err != nil && !strings.Contains(err.Error(), "left to the reaper") {
			t.Fatalf("%s: %v does not name the pending return", what, err)
		}
	}
	degraded("no pending", false)
	c.pending = 1
	degraded("pending seen", true)
	c.sweepDone(true) // the sweep running at the rise: not proof
	degraded("one sweep after the rise", true)
	c.sweepDone(false) // a late charge, or an unread lease count
	degraded("unclean sweep", true)
	c.statsErr = errors.New("drops unreadable")
	c.sweepDone(true)
	degraded("reaper unreadable", true)
	c.statsErr = nil
	degraded("clean sweep two generations after the rise", false)
	degraded("stays closed", false)

	// A rise while the reaper is unreadable: counted from the first
	// readable check.
	c.statsErr = errors.New("drops unreadable")
	c.pending = 2
	degraded("second rise, reaper unreadable", true)
	c.statsErr = nil
	c.sweepDone(true)
	c.sweepDone(true)
	degraded("first readable check after the rise", true)
	c.sweepDone(true)
	degraded("one clean sweep later", true)
	c.sweepDone(true)
	degraded("two clean sweeps after the readable check", false)

	// A qualifying clean sweep followed by an unclean one before the next
	// check still closes the window: the proof is LastCleanGen, not the
	// last sweep's SweepClean.
	c.pending = 3
	degraded("third rise", true)
	c.sweepDone(false)
	c.sweepDone(true) // two generations after the rise: proof
	c.sweepDone(false)
	degraded("clean sweep, then an unclean one before the check", false)

	// No reaper at all: the window never closes.
	c.e.sweep = nil
	c.pending = 4
	degraded("fourth rise, no reaper", true)
	degraded("no reaper, still open", true)

	// A hard cause in a pending window is a sticky NotReady.
	h := newSyncPendingCredit()
	h.pending = 1
	h.e.read = func() ([ExitCreditCounters]uint64, error) {
		now := h.e.baseline
		now[ExitCreditTaskSyncPending]++
		now[ExitCreditDirPending]++
		return now, nil
	}
	if err := h.e.check(); err == nil || errors.Is(err, ErrSharedExitCreditDegraded) {
		t.Fatalf("pending with dir-pending: %v, want NotReady", err)
	}
}

// startLateReaper runs a reaper over f with a short late bound.
func startLateReaper(t *testing.T, f *fakeReapBackend, lateAfter time.Duration, hooks ReaperHooks) (*Reaper, context.CancelFunc) {
	t.Helper()
	r := newReaper(f, ReaperConfig{Sweep: 5 * time.Millisecond, Hooks: hooks})
	r.lateAfter = lateAfter
	ctx, cancel := context.WithCancel(context.Background())
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = r.Wait() })
	return r, cancel
}

// TestReaperLateTaskQuarantined: a lease-free TASK charge in a terminal phase
// that stays not returnable is late: no sweep is clean while it is, and once
// it has been late for the bound it is quarantined (a reaper fault). A late
// charge that is returned before the bound is not quarantined, and the next
// sweep is clean.
func TestReaperLateTaskQuarantined(t *testing.T) {
	f := newFakeReapBackend()
	f.set(ReapTask, 1, fakeReapCharge{cookie: 11, metaCookie: 11, phase: ReapTaskPhaseDead, pending: 1 << 30})
	r, _ := startLateReaper(t, f, 150*time.Millisecond, ReaperHooks{})
	waitReaper(t, "a sweep that finds it late", func() bool { s, _ := r.Stats(); return s.SweepGen > 0 && s.TaskNotYet == 1 && !s.SweepClean })
	waitReaper(t, "the quarantine", func() bool { s, _ := r.Stats(); return s.Faulted == 1 })
	faults := r.Faults()
	if len(faults) != 1 || faults[0].Slot != 1 || faults[0].Cookie != 11 || faults[0].Late < 150*time.Millisecond {
		t.Fatalf("faults %+v, want slot 1 cookie 11 late >= 150ms", faults)
	}
	if !strings.Contains(faults[0].String(), "not returned") {
		t.Fatalf("fault %q", faults[0])
	}
	// Quarantined: no longer late, the sweeps are clean again.
	waitReaper(t, "a clean sweep", func() bool { s, _ := r.Stats(); return s.SweepClean && s.Late == 0 })

	g := newFakeReapBackend()
	g.set(ReapTask, 2, fakeReapCharge{cookie: 22, metaCookie: 22, phase: ReapTaskPhaseDead, pending: 4})
	q, _ := startLateReaper(t, g, time.Hour, ReaperHooks{})
	waitReaper(t, "the late charge returned", func() bool { s, _ := q.Stats(); return s.Tasks == 1 })
	waitReaper(t, "a clean sweep after it", func() bool { s, _ := q.Stats(); return s.SweepClean && s.Late == 0 })
	if s, _ := q.Stats(); s.Faulted != 0 || s.MaxLate <= 0 {
		t.Fatalf("stats %s: want no fault and a late age", s)
	}
}

// TestReaperLateTaskLeaseHeld: a DEAD charge whose death lease is held is not
// the reaper's yet (an unreaped zombie): never late, never quarantined, and
// the sweeps stay clean.
func TestReaperLateTaskLeaseHeld(t *testing.T) {
	f := newFakeReapBackend()
	f.set(ReapTask, 3, fakeReapCharge{cookie: 33, metaCookie: 33, phase: ReapTaskPhaseDead, pending: 1 << 30, leases: 1})
	r, _ := startLateReaper(t, f, 30*time.Millisecond, ReaperHooks{})
	waitReaper(t, "ten sweeps", func() bool { s, _ := r.Stats(); return s.SweepGen >= 10 })
	if s, _ := r.Stats(); s.Faulted != 0 || !s.SweepClean || s.Late != 0 || s.LastCleanGen != s.SweepGen {
		t.Fatalf("stats %s (clean %v, last clean %d of %d): a lease-held charge was treated as late", s, s.SweepClean, s.LastCleanGen, s.SweepGen)
	}
}

// TestReaperLateTaskLeaseUnreadable: a lease count that cannot be read makes
// the sweep unclean and keeps the charge aging (it is not dropped as if a
// lease were held), so a persistent read failure ends in the quarantine.
func TestReaperLateTaskLeaseUnreadable(t *testing.T) {
	f := newFakeReapBackend()
	f.set(ReapTask, 4, fakeReapCharge{cookie: 44, metaCookie: 44, phase: ReapTaskPhaseDead, pending: 1 << 30, leases: 1})
	f.setErr(&f.leasesErr, errors.New("meta unreadable"))
	r, _ := startLateReaper(t, f, 100*time.Millisecond, ReaperHooks{})
	waitReaper(t, "an unclean sweep", func() bool { s, _ := r.Stats(); return s.SweepGen > 0 && !s.SweepClean })
	waitReaper(t, "the quarantine", func() bool { s, _ := r.Stats(); return s.Faulted == 1 })
}

// TestReaperChargeUnreadableNotReady: a charge read failure that persists
// stops the reaper, and the live reaper reports it (NotReady); no sweep after
// it completes, so a pending window stays open meanwhile.
func TestReaperChargeUnreadableNotReady(t *testing.T) {
	f := newFakeReapBackend()
	f.set(ReapTask, 5, fakeReapCharge{cookie: 55, metaCookie: 55, phase: ReapTaskPhaseDead, pending: 1 << 30})
	live := &sharedLiveReaper{}
	r := newReaper(f, ReaperConfig{Sweep: 5 * time.Millisecond, Hooks: ReaperHooks{Fault: live.onFault}})
	if err := live.start(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = live.stop() })
	waitReaper(t, "a sweep", func() bool { s, _ := r.Stats(); return s.SweepGen > 0 })
	c := newSyncPendingCredit()
	c.e.sweep = r.Stats
	c.pending = 1
	if err := c.e.check(); !errors.Is(err, ErrSharedExitCreditDegraded) {
		t.Fatalf("pending: %v, want Degraded", err)
	}
	f.setErr(&f.chargeErr, errors.New("charges unreadable"))
	waitReaper(t, "the reaper to stop", func() bool {
		select {
		case <-live.waited:
			return true
		default:
			return false
		}
	})
	notReady, _ := sharedLiveHealth{reaper: live, exit: c.e}.checks()
	if len(notReady) == 0 || !strings.Contains(errors.Join(notReady...).Error(), "charges unreadable") {
		t.Fatalf("notReady %v, want the stopped reaper", notReady)
	}
	if err := c.e.check(); !errors.Is(err, ErrSharedExitCreditDegraded) {
		t.Fatalf("pending window after the reaper stopped: %v, want still Degraded", err)
	}
}

// TestSharedProductSyncPendingDegraded: on a product node a pending
// synchronous TASK return shows through Degraded while Ready stays nil, also
// when Ready is the check that sees the rise, and clears once the reaper's
// sweep generation shows a clean sweep that started after that check.
func TestSharedProductSyncPendingDegraded(t *testing.T) {
	sharedEnableTestStart(t)
	host := &sharedFakeNativeHost{manifest: sharedProductExactManifest()}
	host.exit[ExitCreditInserted] = 5
	n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(nil)), sharedTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	installSharedPinTest(n)
	if n.host.live == nil || n.host.live.exit == nil {
		t.Fatal("no live exit-credit witness")
	}
	var mu sync.Mutex
	stats := ReaperStats{SweepGen: 10, SweepClean: true, LastCleanGen: 10}
	sweep := func(clean bool) {
		mu.Lock()
		defer mu.Unlock()
		stats.SweepGen++
		stats.SweepClean = clean
		if clean {
			stats.LastCleanGen = stats.SweepGen
		}
	}
	exit := n.host.live.exit
	exit.mu.Lock()
	exit.sweep = func() (ReaperStats, error) { mu.Lock(); defer mu.Unlock(); return stats, nil }
	exit.mu.Unlock()
	const cause = "left to the reaper"
	pendingShown := func(what string, want bool) {
		t.Helper()
		if err := n.Ready(host.gc); err != nil {
			t.Fatalf("%s: Ready %v, want nil", what, err)
		}
		err := n.Degraded(host.gc)
		got := err != nil && strings.Contains(err.Error(), cause)
		if got != want || got && !errors.Is(err, ErrSharedExitCreditDegraded) {
			t.Fatalf("%s: Degraded %v, want the pending return shown: %v", what, err, want)
		}
	}
	pendingShown("before", false)
	host.setExit(func(c *[ExitCreditCounters]uint64, _ *error) {
		c[ExitCreditInserted] += 3
		c[ExitCreditSettled] += 3
		c[ExitCreditTaskSyncPending]++
	})
	pendingShown("pending, Ready sees the rise first", true)
	sweep(true)
	pendingShown("the sweep that ran at the rise", true)
	sweep(true)
	sweep(false)
	pendingShown("clean sweep after the rise, then an unclean one", false)
	if f := n.liveHealthFault(); f != nil {
		t.Fatalf("liveHealthFault: %v, want none", f)
	}
}

// TestReaperLateCookieReplaced: when a slot's late cookie was returned and
// the next sweep finds another cookie late in that slot, the earlier
// cookie's late age still counts in MaxLate, and the new cookie starts its
// own age.
func TestReaperLateCookieReplaced(t *testing.T) {
	r := newReaper(newFakeReapBackend(), ReaperConfig{})
	key := reapKey{ReapTask, 3}
	t0 := time.Unix(1000, 0)
	r.markLate(key, 31, t0)
	r.markLate(key, 32, t0.Add(40*time.Millisecond))
	if r.stats.MaxLate != 40*time.Millisecond {
		t.Fatalf("MaxLate %s, want 40ms (cookie 31's late age)", r.stats.MaxLate)
	}
	if l := r.late[3]; l.cookie != 32 || !l.since.Equal(t0.Add(40*time.Millisecond)) {
		t.Fatalf("late record %+v, want cookie 32 late from its own first sweep", l)
	}
}
