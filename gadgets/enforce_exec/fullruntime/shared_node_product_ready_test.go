// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ebpf/nativeattach"
)

// sharedReportingPublisher is the fake publisher with the adoption,
// revision and image-ledger reports a product publisher exposes.
type sharedReportingPublisher struct {
	*sharedFakePublisher
	adoption []SharedAdoptionStatus
	revision []SharedRevisionStatus
	image    error
}

func (p *sharedReportingPublisher) adoptionStatus(slot uint32) (SharedAdoptionStatus, bool) {
	for _, st := range p.adoption {
		if st.Slot == slot {
			return st, true
		}
	}
	return SharedAdoptionStatus{}, false
}

func (p *sharedReportingPublisher) adoptionReport() ([]SharedAdoptionStatus, map[string]uint64) {
	return p.adoption, map[string]uint64{}
}

func (p *sharedReportingPublisher) revisionReport(slot uint32) (SharedRevisionStatus, bool) {
	for _, st := range p.revision {
		if st.Slot == slot {
			return st, true
		}
	}
	return SharedRevisionStatus{}, false
}

func (p *sharedReportingPublisher) revisionReports() []SharedRevisionStatus { return p.revision }

func (p *sharedReportingPublisher) imageHealth() error { return p.image }

// startSharedProductTestNode starts a live product node (product flag, no
// qualification build) over the fake native host, with the reporting
// publisher; the kernel probe is a healthy fake of the first pin.
func startSharedProductTestNode(t *testing.T) (*NodeEnforcer, *sharedFakeNativeHost, *sharedReportingPublisher, *fakeProductKernel) {
	t.Helper()
	sharedProductBuild(t)
	oldNS := sharedNamespaceCheck
	sharedNamespaceCheck = func() error { return nil }
	t.Cleanup(func() { sharedNamespaceCheck = oldNS })
	k := arbitraryProductKernel()
	useProductKernel(t, k)
	host := &sharedFakeNativeHost{manifest: sharedProductExactManifest()}
	pub := &sharedReportingPublisher{sharedFakePublisher: newSharedFakePublisher()}
	seams := host.qualification(func(operators.GadgetContext) (SharedRoutePublisher, error) { return pub, nil })
	n, err := startLiveSharedNode(t.Context(), sharedQualifiedConfig(), host.run, seams, true)
	if err != nil {
		t.Fatalf("product node: %v", err)
	}
	t.Cleanup(func() { _ = n.StopNode(context.WithoutCancel(t.Context())) })
	if !n.host.product || n.host.qualified || !n.host.liveHost() {
		t.Fatalf("product=%v qualified=%v live=%v", n.host.product, n.host.qualified, n.host.liveHost())
	}
	return n, host, pub, k
}

// requireProductReady requires Ready nil and Degraded to match degraded
// (empty: nil).
func requireProductReady(t *testing.T, n *NodeEnforcer, gc operators.GadgetContext, degraded string) {
	t.Helper()
	if err := n.Ready(gc); err != nil {
		t.Fatalf("Ready: %v, want nil", err)
	}
	err := n.Degraded(gc)
	if degraded == "" && err != nil || degraded != "" && (err == nil || !strings.Contains(err.Error(), degraded)) {
		t.Fatalf("Degraded: %v, want %q", err, degraded)
	}
}

// requireProductNotReady requires a typed Ready failure naming reason.
func requireProductNotReady(t *testing.T, n *NodeEnforcer, gc operators.GadgetContext, reason string) error {
	t.Helper()
	err := n.Ready(gc)
	if !errors.Is(err, ErrSharedNodeNotReady) || errors.Is(err, ErrSharedNativeUnavailable) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("Ready: %v, want ErrSharedNodeNotReady with %q", err, reason)
	}
	return err
}

// TestSharedProductReadySplit (plan 3.5): a healthy product node is Ready
// with zero bindings; each NotReady input fails Ready with
// ErrSharedNodeNotReady; each Degraded input leaves Ready nil and shows in
// Degraded.
func TestSharedProductReadySplit(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		n, host, _, _ := startSharedProductTestNode(t)
		if len(n.bindings) != 0 {
			t.Fatalf("bindings %d", len(n.bindings))
		}
		requireProductReady(t, n, host.gc, "")
		if err := (sharedQualifiedOperator{n}).Ready(host.gc); err != nil {
			t.Fatalf("startup readiness: %v", err)
		}
	})
	t.Run("receipt", func(t *testing.T) {
		n, host, _, _ := startSharedProductTestNode(t)
		host.removedLinkID = n.host.live.receipts["opaque_real_owner_reader_begin_probe"].LinkID
		err := requireProductNotReady(t, n, host.gc, "bpf_lsm_bprm_check_security")
		var notReady *nativeattach.ErrNotReady
		if !errors.As(err, &notReady) {
			t.Fatalf("receipt Ready: %v, want nativeattach.ErrNotReady", err)
		}
	})
	t.Run("reaper", func(t *testing.T) {
		n, host, _, _ := startSharedProductTestNode(t)
		waitReaper(t, "first sweep", func() bool { s, _ := host.reaper.Stats(); return s.Sweeps >= 1 })
		host.reapBackend.events <- reapEvent{cookie: 4, slot: 8, kind: ReapEventTaskDead} // malformed: faults
		<-n.host.live.reaper.waited
		requireProductNotReady(t, n, host.gc, "reaper")
	})
	witnesses := map[string]func(*sharedFakeNativeHost){
		"credit at exit": func(h *sharedFakeNativeHost) {
			h.setExit(func(_ *[ExitCreditCounters]uint64, err *error) { *err = errors.New("exit witness read failed") })
		},
		"exec-capsule": func(h *sharedFakeNativeHost) {
			h.setCapsule(func(_ *[SharedCapsuleCounters]uint64, err *error) { *err = errors.New("capsule witness read failed") })
		},
		"birth-park": func(h *sharedFakeNativeHost) {
			h.setBirthPark(func(_ *[BirthParkStats]uint64, err *error) { *err = errors.New("birth-park witness read failed") })
		},
		"fact witness": func(h *sharedFakeNativeHost) {
			h.setFacts(func(_ *[FactStats]uint64, err *error) { *err = errors.New("fact witness read failed") })
		},
	}
	for name, fail := range witnesses {
		t.Run(name, func(t *testing.T) {
			n, host, _, _ := startSharedProductTestNode(t)
			fail(host)
			requireProductNotReady(t, n, host.gc, "read failed")
		})
	}
	t.Run("strict refused", func(t *testing.T) {
		n, host, _, _ := startSharedProductTestNode(t)
		n.mu.Lock()
		n.host.strictRefused = errors.New("agent pid namespace is not the initial one")
		n.mu.Unlock()
		requireProductNotReady(t, n, host.gc, "strict publication refused")
	})
	t.Run("ftrace flipped after start", func(t *testing.T) {
		n, host, _, k := startSharedProductTestNode(t)
		k.ftrace = "0"
		requireProductNotReady(t, n, host.gc, "ftrace is not enabled")
		k.ftrace = "1"
		requireProductReady(t, n, host.gc, "")
	})
	t.Run("livepatch after start", func(t *testing.T) {
		n, host, _, k := startSharedProductTestNode(t)
		k.tainted = "32768"
		requireProductNotReady(t, n, host.gc, "livepatched")
	})
	t.Run("stopped", func(t *testing.T) {
		n, host, _, _ := startSharedProductTestNode(t)
		if err := n.StopNode(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := n.Ready(host.gc); err == nil {
			t.Fatal("Ready after StopNode")
		}
		if err := n.Degraded(host.gc); err == nil {
			t.Fatal("Degraded after StopNode")
		}
	})
	t.Run("image ledger", func(t *testing.T) {
		n, host, pub, _ := startSharedProductTestNode(t)
		pub.image = errors.New("image ledger count mismatch")
		requireProductReady(t, n, host.gc, "image ledger count mismatch")
	})
	t.Run("adoption", func(t *testing.T) {
		n, host, pub, _ := startSharedProductTestNode(t)
		pub.adoption = []SharedAdoptionStatus{{Slot: 0, Cgroup: 11, Reason: "init gone"}}
		requireProductReady(t, n, host.gc, "adoption refused (init gone")
	})
	t.Run("revision", func(t *testing.T) {
		n, host, pub, _ := startSharedProductTestNode(t)
		pub.revision = []SharedRevisionStatus{{Slot: 1, Reason: RevisionDrainTimeout, Generation: 3}}
		requireProductReady(t, n, host.gc, "revision "+RevisionDrainTimeout)
	})
	t.Run("overlay", func(t *testing.T) {
		n, host, _, _ := startSharedProductTestNode(t)
		reason := fmt.Errorf("overlay module BTF unavailable")
		n.host.overlayFailure.Store(&reason)
		requireProductReady(t, n, host.gc, "FromImage policies refused")
	})
}

// TestSharedProductHealthRouting: the fail-closed witness routes by state
// (Degraded to Degraded, NotReady and Unknown to NotReady), and the
// qualified join keeps every input.
func TestSharedProductHealthRouting(t *testing.T) {
	witness := func(state SharedFailClosedState, fault error) *sharedLiveFailClosed {
		return &sharedLiveFailClosed{gated: true, closed: true, last: SharedFailClosedHealth{State: state}, fault: fault}
	}
	for name, tc := range map[string]struct {
		w                 *sharedLiveFailClosed
		notReady, degrade bool
	}{
		"healthy":  {witness(SharedFailClosedHealthy, nil), false, false},
		"degraded": {witness(SharedFailClosedDegraded, nil), false, true},
		"notready": {witness(SharedFailClosedNotReady, nil), true, false},
		"unknown":  {witness(SharedFailClosedHealthy, fmt.Errorf("read failed: %w", ErrSharedFailClosedUnknown)), true, false},
		"ungated":  {&sharedLiveFailClosed{gated: false, last: SharedFailClosedHealth{State: SharedFailClosedNotReady}}, false, false},
	} {
		h := sharedLiveHealth{failClosed: tc.w}
		notReady, degraded := h.checks()
		if (len(notReady) != 0) != tc.notReady || (len(degraded) != 0) != tc.degrade {
			t.Errorf("%s: notReady %v degraded %v", name, notReady, degraded)
		}
		if err := sharedProductReady(h, nil); (err != nil) != tc.notReady || err != nil && !errors.Is(err, ErrSharedNodeNotReady) {
			t.Errorf("%s: product Ready %v", name, err)
		}
		if err := h.check(); (err != nil) != (tc.notReady || tc.degrade) {
			t.Errorf("%s: qualified check %v", name, err)
		}
	}
	if notReady, _ := (sharedLiveHealth{unavailable: true}).checks(); len(notReady) != 1 || !errors.Is(notReady[0], ErrSharedNativeUnavailable) {
		t.Fatalf("unavailable: %v", notReady)
	}
	if err := (sharedLiveHealth{unavailable: true}).check(); err != ErrSharedNativeUnavailable { //nolint:errorlint // Assert the qualification check still returns the exact sentinel (unchanged behaviour).
		t.Fatalf("unavailable check: %v", err)
	}
}

// sharedExitCreditAt builds a one-window sharedLiveExitCredit with an injected
// reading and a fixed clock, for the routing table.
func sharedExitCreditAt(mut func(*[ExitCreditCounters]uint64), readErr error) *sharedLiveExitCredit {
	base := [ExitCreditCounters]uint64{ExitCreditInserted: 5}
	now := base
	mut(&now)
	clk := time.Unix(1_000_000, 0)
	return &sharedLiveExitCredit{
		capacity: 8192, baseline: base,
		read: func() ([ExitCreditCounters]uint64, error) { return now, readErr },
		now:  func() time.Time { return clk },
	}
}

// markLive raises Live and HighCrossed to the high-water mark (75% of 8192 =
// 6144) in a window, the soft "node table over 75% full" cause.
func markLive(c *[ExitCreditCounters]uint64) {
	c[ExitCreditInserted] += 6200
	c[ExitCreditSettled] += 6200
	c[ExitCreditLive] = 6200
	c[ExitCreditHighWater] = 6200
	c[ExitCreditHighCrossed]++
}

// TestSharedProductExitCreditRouting: the credit-at-exit witness routes
// the two soft causes (an account-overflow-only window, and the high-water mark
// alone) to Degraded (the node stays Ready), and every hard cause - alone or
// together with a soft cause - to NotReady. The hard-with-soft rows are the
// mutant guards for SoftDegradedOnly: drop its Faults==0 term and every
// fault+soft row wrongly degrades; drop the hard==0 term and every
// refused/slow-path+soft row wrongly degrades; drop the AccountOverflowed term
// and "account overflow" wrongly sticks NotReady; drop the HighWater term and
// "high-water mark" wrongly sticks NotReady.
func TestSharedProductExitCreditRouting(t *testing.T) {
	soft := map[string]func(*[ExitCreditCounters]uint64){
		"account-overflow": func(c *[ExitCreditCounters]uint64) {
			c[ExitCreditInserted] += 3
			c[ExitCreditSettled] += 3
			c[ExitCreditAccountOverflow] += 2
		},
		"high-water mark": markLive,
	}
	// Every hard cause: each alone is NotReady, and each paired with a soft
	// cause is still NotReady (the hard cause wins).
	hard := map[string]func(*[ExitCreditCounters]uint64){
		"overflow":        func(c *[ExitCreditCounters]uint64) { c[ExitCreditOverflow]++ },
		"busy":            func(c *[ExitCreditCounters]uint64) { c[ExitCreditBusy]++ },
		"blocked":         func(c *[ExitCreditCounters]uint64) { c[ExitCreditBlocked]++ },
		"dir-pending":     func(c *[ExitCreditCounters]uint64) { c[ExitCreditDirPending]++ },
		"dir-faulted":     func(c *[ExitCreditCounters]uint64) { c[ExitCreditDirFaulted]++ },
		"tomb-fault":      func(c *[ExitCreditCounters]uint64) { c[ExitCreditTombFault]++ },
		"unsettled-fault": func(c *[ExitCreditCounters]uint64) { c[ExitCreditUnsettledFault]++ },
		"held-stuck":      func(c *[ExitCreditCounters]uint64) { c[ExitCreditHeldStuck]++ },
		"stale":           func(c *[ExitCreditCounters]uint64) { c[ExitCreditStale]++ },
	}
	type tcase struct {
		mut               func(*[ExitCreditCounters]uint64)
		readErr           error
		notReady, degrade bool
	}
	cases := map[string]tcase{
		"healthy":            {func(c *[ExitCreditCounters]uint64) { c[ExitCreditInserted] += 3; c[ExitCreditSettled] += 3 }, nil, false, false},
		"witness unreadable": {func(c *[ExitCreditCounters]uint64) {}, errors.New("read failed"), true, false},
		"counter backwards":  {func(c *[ExitCreditCounters]uint64) { c[ExitCreditInserted] = 0 }, nil, true, false},
	}
	for sn, sf := range soft {
		cases[sn] = tcase{sf, nil, false, true} // soft alone: Degraded, Ready
		for hn, hf := range hard {
			sf, hf := sf, hf
			cases[hn] = tcase{hf, nil, true, false} // hard alone: NotReady
			cases[hn+"+"+sn] = tcase{func(c *[ExitCreditCounters]uint64) { sf(c); hf(c) }, nil, true, false}
		}
		// a soft cause together with an Unknown (unreadable) is still NotReady
		cases[sn+"+unreadable"] = tcase{sf, errors.New("read failed"), true, false}
	}
	for name, tc := range cases {
		h := sharedLiveHealth{exit: sharedExitCreditAt(tc.mut, tc.readErr)}
		notReady, degraded := h.checks()
		if (len(notReady) != 0) != tc.notReady || (len(degraded) != 0) != tc.degrade {
			t.Errorf("%s: notReady %v degraded %v, want notReady=%v degraded=%v", name, notReady, degraded, tc.notReady, tc.degrade)
		}
		if err := sharedProductReady(h, nil); (err != nil) != tc.notReady || err != nil && !errors.Is(err, ErrSharedNodeNotReady) {
			t.Errorf("%s: product Ready %v, want notReady=%v", name, err, tc.notReady)
		}
	}
}

// TestSharedExitCreditMarkWindow proves the high-water mark is a windowed
// Degraded, not a sticky node fault: Degraded while Live is at the mark and for
// FailClosedRateDegradedWindow after the last crossing, healthy after, and a
// second crossing long after the first re-opens it (the fixed-baseline trap:
// HighCrossed and the HighWater gauge stay set for ever, so the window must key
// on a rise since the last check, not on their absolute value).
func TestSharedExitCreditMarkWindow(t *testing.T) {
	base := [ExitCreditCounters]uint64{ExitCreditInserted: 10}
	var now [ExitCreditCounters]uint64
	var clk time.Time
	e := &sharedLiveExitCredit{
		capacity: 8192, baseline: base,
		read: func() ([ExitCreditCounters]uint64, error) { return now, nil },
		now:  func() time.Time { return clk },
	}
	degradedNow := func() bool {
		err := e.check()
		if err != nil && !errors.Is(err, ErrSharedExitCreditDegraded) {
			t.Fatalf("mark window became a sticky fault: %v", err)
		}
		return err != nil
	}
	t0 := time.Unix(2_000_000, 0)
	// Crossing: Live at the mark (6200 >= 6144), one upward crossing.
	clk = t0
	now = base
	now[ExitCreditInserted] += 6200
	now[ExitCreditSettled] += 6200
	now[ExitCreditLive] = 6200
	now[ExitCreditHighWater] = 6200
	now[ExitCreditHighCrossed] = base[ExitCreditHighCrossed] + 1
	if !degradedNow() {
		t.Fatal("not Degraded at the crossing")
	}
	// Live drains below the mark; no new crossing. HighCrossed and the gauge
	// stay set (the trap). Degraded at 59s, healthy at 60s.
	now[ExitCreditLive] = 100
	clk = t0.Add(59 * time.Second)
	if !degradedNow() {
		t.Error("not Degraded at 59s after the crossing")
	}
	clk = t0.Add(FailClosedRateDegradedWindow)
	if degradedNow() {
		t.Error("still Degraded at 60s - the mark window is sticky (trap not handled)")
	}
	// A long-past single crossing must not re-arm: still healthy much later
	// though HighCrossed/gauge are still above baseline.
	clk = t0.Add(10 * time.Minute)
	if degradedNow() {
		t.Error("a long-past crossing kept the node Degraded (fixed-baseline trap)")
	}
	// A genuine second crossing (HighCrossed rises again, Live at the mark)
	// re-opens the window.
	t1 := t0.Add(10 * time.Minute)
	clk = t1
	now[ExitCreditLive] = 6200
	now[ExitCreditHighCrossed] = base[ExitCreditHighCrossed] + 2
	if !degradedNow() {
		t.Fatal("a second crossing did not re-open the mark window")
	}
	now[ExitCreditLive] = 100
	clk = t1.Add(59 * time.Second)
	if !degradedNow() {
		t.Error("second window: not Degraded at 59s")
	}
	clk = t1.Add(FailClosedRateDegradedWindow)
	if degradedNow() {
		t.Error("second window: still Degraded at 60s")
	}
	if f := e.fault; f != nil {
		t.Errorf("the mark window latched a sticky fault: %v", f)
	}
}

// TestSharedExitCreditMarkWindowPeaks covers the peak cases the window must
// not drop: a crossing that drained between two checks, a long period above
// the mark that then drops, and a gauge that rises below the mark under
// account-overflow (which must not open the mark window).
func TestSharedExitCreditMarkWindowPeaks(t *testing.T) {
	base := [ExitCreditCounters]uint64{ExitCreditInserted: 10}
	build := func() (*sharedLiveExitCredit, *[ExitCreditCounters]uint64, *time.Time) {
		now := base
		var clk time.Time
		e := &sharedLiveExitCredit{
			capacity: 8192, baseline: base,
			read: func() ([ExitCreditCounters]uint64, error) { return now, nil },
			now:  func() time.Time { return clk },
		}
		return e, &now, &clk
	}
	markText := func(err error) bool { return err != nil && strings.Contains(err.Error(), "node's table") }
	overflowText := func(err error) bool { return err != nil && strings.Contains(err.Error(), "container's share") }

	// 1. A peak between two checks: HighCrossed rose and the gauge is at 6200,
	//    but Live already drained to 100 by the check. Must be Degraded.
	e, now, clk := build()
	t0 := time.Unix(5_000_000, 0)
	*clk = t0
	now[ExitCreditInserted] += 6200
	now[ExitCreditSettled] += 6200
	now[ExitCreditHighWater] = 6200
	now[ExitCreditHighCrossed] = base[ExitCreditHighCrossed] + 1
	now[ExitCreditLive] = 100 // drained before the poll
	if err := e.check(); !markText(err) {
		t.Errorf("drained peak not reported as a mark Degraded: %v", err)
	}
	*clk = t0.Add(59 * time.Second)
	if err := e.check(); !markText(err) {
		t.Errorf("drained peak: not Degraded at 59s: %v", err)
	}
	*clk = t0.Add(FailClosedRateDegradedWindow)
	if err := e.check(); err != nil {
		t.Errorf("drained peak: still Degraded at 60s: %v", err)
	}

	// 2. Live at the mark for 5 minutes, then drops. Must stay Degraded the
	//    full window after the drop, not heal at once.
	e, now, clk = build()
	t0 = time.Unix(6_000_000, 0)
	now[ExitCreditInserted] += 7000
	now[ExitCreditSettled] += 7000
	now[ExitCreditHighWater] = 6200
	now[ExitCreditHighCrossed] = base[ExitCreditHighCrossed] + 1
	now[ExitCreditLive] = 6200
	for s := 0; s <= 300; s += 30 { // held above the mark for 5 min
		*clk = t0.Add(time.Duration(s) * time.Second)
		if err := e.check(); !markText(err) {
			t.Fatalf("held at mark: not Degraded at %ds: %v", s, err)
		}
	}
	drop := t0.Add(300 * time.Second)
	now[ExitCreditLive] = 100
	*clk = drop.Add(59 * time.Second)
	if err := e.check(); !markText(err) {
		t.Errorf("held at mark then dropped: not Degraded 59s after the drop: %v", err)
	}
	*clk = drop.Add(FailClosedRateDegradedWindow)
	if err := e.check(); err != nil {
		t.Errorf("held at mark then dropped: still Degraded 60s after the drop: %v", err)
	}

	// 3. account-overflow active, gauge rises 4000 -> 5000 (below the 6144
	//    mark), Live below the mark. Only the overflow text, never the mark.
	e, now, clk = build()
	t0 = time.Unix(7_000_000, 0)
	*clk = t0
	now[ExitCreditAccountOverflow]++
	now[ExitCreditHighWater] = 4000
	now[ExitCreditLive] = 4000
	if err := e.check(); !overflowText(err) || markText(err) {
		t.Errorf("overflow + gauge 4000: want overflow-only, got %v", err)
	}
	*clk = t0.Add(time.Second)
	now[ExitCreditAccountOverflow]++
	now[ExitCreditHighWater] = 5000
	now[ExitCreditLive] = 5000
	if err := e.check(); !overflowText(err) || markText(err) {
		t.Errorf("overflow + gauge rose to 5000 (below mark): want overflow-only, got %v", err)
	}
}

// TestSharedExitCreditSticky proves every hard cause (and a soft cause that
// arrives after it) stays a sticky NotReady: once latched the fault persists
// even when the witness reads clean. The latch mutant guard: if softWindow
// latched the soft error in e.fault, the clean re-read below would still be
// NotReady and the first case (soft then clean) would fail.
func TestSharedExitCreditSticky(t *testing.T) {
	base := [ExitCreditCounters]uint64{ExitCreditInserted: 10}
	build := func() (*sharedLiveExitCredit, *[ExitCreditCounters]uint64, *time.Time) {
		now := base
		clk := time.Unix(3_000_000, 0)
		e := &sharedLiveExitCredit{
			capacity: 8192, baseline: base,
			read: func() ([ExitCreditCounters]uint64, error) { return now, nil },
			now:  func() time.Time { return clk },
		}
		return e, &now, &clk
	}
	// A soft cause then a clean read must NOT be sticky (not latched).
	e, now, _ := build()
	now[ExitCreditAccountOverflow]++
	if err := e.check(); !errors.Is(err, ErrSharedExitCreditDegraded) {
		t.Fatalf("account overflow not Degraded: %v", err)
	}
	*now = base // clean; window still open but delta gone is irrelevant
	// far future so the window is closed; clean reading -> healthy, not sticky
	e.now = func() time.Time { return time.Unix(3_000_000, 0).Add(time.Hour) }
	if err := e.check(); err != nil {
		t.Fatalf("soft cause latched sticky: %v", err)
	}
	// Each hard cause latches: NotReady, and stays so after a clean read.
	for name, hf := range map[string]func(*[ExitCreditCounters]uint64){
		"lease fault": func(c *[ExitCreditCounters]uint64) { c[ExitCreditLeaseFault]++ },
		"stale":       func(c *[ExitCreditCounters]uint64) { c[ExitCreditStale]++ },
		"overflow":    func(c *[ExitCreditCounters]uint64) { c[ExitCreditOverflow]++ },
		"dir-pending": func(c *[ExitCreditCounters]uint64) { c[ExitCreditDirPending]++ },
	} {
		e, now, _ := build()
		hf(now)
		first := e.check()
		if first == nil || errors.Is(first, ErrSharedExitCreditDegraded) {
			t.Errorf("%s: not a sticky NotReady fault: %v", name, first)
		}
		*now = base
		if again := e.check(); again == nil || again.Error() != first.Error() {
			t.Errorf("%s: not sticky after a clean read: %v", name, again)
		}
	}
}

// TestSharedBindingProtected: the per-binding contract (plan Q6/F4).
func TestSharedBindingProtected(t *testing.T) {
	good := SharedBindingStatus{Attached: true, RouteReserved: true, RoutePublished: true, Generation: 3}
	if err := good.Protected(3); err != nil {
		t.Fatalf("protected binding: %v", err)
	}
	for name, mutate := range map[string]func(*SharedBindingStatus){
		"fault":               func(s *SharedBindingStatus) { s.Fault = errors.New("receipt gone") },
		"not attached":        func(s *SharedBindingStatus) { s.Attached = false },
		"unpublished":         func(s *SharedBindingStatus) { s.RoutePublished = false },
		"withdraw pending":    func(s *SharedBindingStatus) { s.WithdrawPending = true },
		"generation mismatch": func(s *SharedBindingStatus) { s.Generation = 2 },
		"adoption refused":    func(s *SharedBindingStatus) { s.Adoption = &SharedAdoptionStatus{Reason: "init gone"} },
		"removed":             func(s *SharedBindingStatus) { s.Removed = true },
	} {
		s := good
		mutate(&s)
		if err := s.Protected(3); err == nil {
			t.Errorf("%s: protected", name)
		}
	}
	if err := (SharedBindingStatus{Attached: true, RoutePublished: true}).Protected(0); err == nil {
		t.Fatal("generation 0 protected")
	}
}

// TestSharedProductStartupGate (review L2): product startup readiness
// fails only on NotReady inputs, the Strict namespace and the kernel
// controls; a Degraded input (here the image ledger) never fails product
// startup, while the qualification startup still joins it.
func TestSharedProductStartupGate(t *testing.T) {
	start := func(t *testing.T, image error, namespace error, product bool) (*NodeEnforcer, *sharedFakeNativeHost, error) {
		t.Helper()
		if product {
			sharedProductBuild(t)
		} else {
			sharedEnableQualification(t)
		}
		oldNS := sharedNamespaceCheck
		sharedNamespaceCheck = func() error { return namespace }
		t.Cleanup(func() { sharedNamespaceCheck = oldNS })
		useProductKernel(t, arbitraryProductKernel())
		manifest := sharedProductExactManifest()
		if !product {
			manifest = sharedProductFakeManifest()
		}
		host := &sharedFakeNativeHost{manifest: manifest}
		pub := &sharedReportingPublisher{sharedFakePublisher: newSharedFakePublisher(), image: image}
		seams := host.qualification(func(operators.GadgetContext) (SharedRoutePublisher, error) { return pub, nil })
		n, err := startLiveSharedNode(t.Context(), sharedQualifiedConfig(), host.run, seams, product)
		if n != nil {
			t.Cleanup(func() { _ = n.StopNode(context.WithoutCancel(t.Context())) })
		}
		return n, host, err
	}
	ledger := errors.New("image ledger count mismatch")
	t.Run("product, Degraded at startup", func(t *testing.T) {
		n, host, err := start(t, ledger, nil, true)
		if err != nil {
			t.Fatalf("product startup failed on a Degraded input: %v", err)
		}
		requireProductReady(t, n, host.gc, "image ledger count mismatch")
	})
	t.Run("product, Strict namespace refused", func(t *testing.T) {
		_, host, err := start(t, nil, errors.New("agent pid namespace is not the initial one"), true)
		if !errors.Is(err, ErrSharedNodeNotReady) || !strings.Contains(err.Error(), "strict publication refused") || host.stops != 1 {
			t.Fatalf("product startup: %v stops %d, want a typed refusal and teardown", err, host.stops)
		}
	})
	t.Run("qualification, Degraded at startup", func(t *testing.T) {
		_, _, err := start(t, ledger, nil, false)
		if err == nil || !strings.Contains(err.Error(), "image ledger count mismatch") {
			t.Fatalf("qualification startup: %v, want the joined Degraded input", err)
		}
	})
}
