// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sharedFakeCommander scripts the product commands and records the calls.
type sharedFakeCommander struct {
	mu                       sync.Mutex
	calls                    []string
	publish, verifyCode      uint32
	finishCode               uint32
	finishDetail             sharedFinishDetail
	taskCodes                map[uint32]uint32
	quarantineMisses         int // incomplete quarantine runs before a complete one
	withdrawCodes            []uint32
	recycleCodes             []uint32
	recycleErrs              []error       // per recycle call, before recycleCodes (nil: none)
	recycleGate              chan struct{} // non-nil: a successful recycle waits until it is closed
	reviseCode, withdrawCode uint32
	routeState               SharedRouteState
	routeAdopting            bool
	routeOwn                 bool // with routeAdopting: the kernel's SE_ROUTE_ADOPTION_OWN marker
	routeNode                bool // with routeAdopting: SE_ROUTE_ADOPTION_NODE
	routeFaults              uint32
	adoptingErrs             int    // failing adopting reads before the next good one
	adoptingHook             func() // non-nil: called after each adopting read is taken, before it returns
	verifyExited             bool
	verifyErr                error
	publishErr               error
	reviseErr                error
}

func (f *sharedFakeCommander) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *sharedFakeCommander) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *sharedFakeCommander) publishFirst(_ context.Context, _ uint32, _ uint64, _ SharedBindingPolicy, _ SharedInitIdentity) (uint32, error) {
	f.record("publish")
	return f.publish, f.publishErr
}

func (f *sharedFakeCommander) revise(context.Context, uint32, uint64, SharedBindingPolicy) (uint32, error) {
	f.record("revise")
	return f.reviseCode, f.reviseErr
}

func (f *sharedFakeCommander) verify(context.Context, uint32, uint64, SharedInitIdentity) (uint32, bool, error) {
	f.record("verify")
	return f.verifyCode, f.verifyExited, f.verifyErr
}

func (f *sharedFakeCommander) adoptTask(_ context.Context, _ uint32, _ uint64, tid uint32, _ SharedInitIdentity) (uint32, error) {
	f.record("task:" + string(rune('0'+tid)))
	return f.taskCodes[tid], nil
}

func (f *sharedFakeCommander) finish(context.Context, uint32, uint64) (uint32, sharedFinishDetail, error) {
	f.record("finish")
	return f.finishCode, f.finishDetail, nil
}

func (f *sharedFakeCommander) quarantine(context.Context, uint32, uint64) (sharedQuarantineResult, error) {
	f.record("quarantine")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.quarantineMisses == 0 {
		return sharedQuarantineResult{Complete: true, Quarantined: 2}, nil
	}
	f.quarantineMisses--
	return sharedQuarantineResult{Quarantined: 1, Missed: 1}, nil
}

func (f *sharedFakeCommander) pop(codes *[]uint32) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(*codes) == 0 {
		return sharedProductOK
	}
	code := (*codes)[0]
	*codes = (*codes)[1:]
	return code
}

func (f *sharedFakeCommander) withdraw(context.Context, uint32, uint64) (uint32, error) {
	f.record("withdraw")
	if f.withdrawCodes == nil {
		return f.withdrawCode, nil
	}
	return f.pop(&f.withdrawCodes), nil
}

func (f *sharedFakeCommander) recycle(ctx context.Context, _ uint32) (uint32, error) {
	f.record("recycle")
	f.mu.Lock()
	if len(f.recycleErrs) > 0 {
		err := f.recycleErrs[0]
		f.recycleErrs = f.recycleErrs[1:]
		f.mu.Unlock()
		if err != nil {
			return 0, err
		}
	} else {
		f.mu.Unlock()
	}
	code := f.pop(&f.recycleCodes)
	if code == sharedProductOK && f.recycleGate != nil {
		select {
		case <-f.recycleGate:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	return code, nil
}

func (f *sharedFakeCommander) route(uint32) (SharedRouteState, error) {
	return f.routeState, nil
}

func (f *sharedFakeCommander) adopting(slot uint32) (uint32, uint32, uint32, error) {
	f.mu.Lock()
	hook := f.adoptingHook
	marker, class, faults, err := f.adoptingLocked()
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return marker, class, faults, err
}

func (f *sharedFakeCommander) adoptingLocked() (uint32, uint32, uint32, error) {
	if f.adoptingErrs > 0 {
		f.adoptingErrs--
		return 0, 0, 0, errors.New("route unreadable")
	}
	switch {
	case f.routeAdopting && f.routeOwn:
		return sharedRouteAdoptionOwn, f.routeState.Class, f.routeFaults, nil
	case f.routeAdopting && f.routeNode:
		return sharedRouteAdoptionNode, f.routeState.Class, f.routeFaults, nil
	case f.routeAdopting:
		return sharedRouteAdopting, f.routeState.Class, f.routeFaults, nil
	}
	return 0, f.routeState.Class, f.routeFaults, nil
}

// sharedFakeThreads is a controllable cgroup.threads listing.
type sharedFakeThreads struct {
	mu   sync.Mutex
	tids []uint32
	gone bool
}

func (t *sharedFakeThreads) list(uint32) ([]uint32, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gone {
		return nil, errCgroupGone
	}
	return append([]uint32(nil), t.tids...), nil
}

func (t *sharedFakeThreads) set(tids []uint32, gone bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tids, t.gone = tids, gone
}

// newTestProductPublisher uses a fake clock: every sleep advances it.
func newTestProductPublisher(cmd *sharedFakeCommander, threads *sharedFakeThreads) (*productRoutePublisher, func() time.Duration) {
	p := newProductRoutePublisher(cmd, threads.list)
	var mu sync.Mutex
	elapsed := time.Duration(0)
	base := time.Unix(1000, 0)
	p.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return base.Add(elapsed) }
	p.sleep = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		mu.Lock()
		elapsed += d
		mu.Unlock()
		time.Sleep(time.Millisecond)
		return ctx.Err()
	}
	return p, func() time.Duration { mu.Lock(); defer mu.Unlock(); return elapsed }
}

var sharedTestInit = SharedInitIdentity{TGID: 7, StartTicks: 4242, MountNS: 4026531999}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestProductPublisherAdoptsLeaderFirst(t *testing.T) {
	cmd := &sharedFakeCommander{taskCodes: map[uint32]uint32{5: sharedProductRetry}, routeState: SharedRouteState{Generation: 1, Class: 2}}
	threads := &sharedFakeThreads{tids: []uint32{5, 9, 7, 9}}
	p, _ := newTestProductPublisher(cmd, threads)
	defer p.Close()
	state, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
	if err != nil || state != cmd.routeState {
		t.Fatalf("publish: %+v %v", state, err)
	}
	// Leader 7 first, duplicates dropped; the vanished tid 5 (code 1) is
	// left to finish's count rule.
	want := []string{"publish", "verify", "task:7", "task:5", "task:9", "finish"}
	if got := cmd.log(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %v, want %v", got, want)
	}
	if _, reported := p.adoptionStatus(0); reported {
		t.Fatal("successful adoption reported a failure")
	}
}

// TestProductPublisherUnverifiedLabels: a pass 1 that could not run or be
// read (a command error, the thread list, a tid 0) is AdoptionUnverified,
// never AdoptionIdentity, the container's own reason; a pass 1 refusal is
// AdoptionIdentity.
func TestProductPublisherUnverifiedLabels(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cmd     *sharedFakeCommander
		threads *sharedFakeThreads
		reason  string
	}{
		{"verify refused", &sharedFakeCommander{verifyCode: sharedProductRefused}, &sharedFakeThreads{tids: []uint32{7}}, AdoptionRefusedIdentity},
		{"verify command error", &sharedFakeCommander{verifyErr: errors.New("run")}, &sharedFakeThreads{tids: []uint32{7}}, AdoptionRefusedUnverified},
		{"verify other code", &sharedFakeCommander{verifyCode: sharedProductInvariant}, &sharedFakeThreads{tids: []uint32{7}}, AdoptionRefusedUnverified},
		{"threads unreadable", &sharedFakeCommander{}, &sharedFakeThreads{gone: true}, AdoptionRefusedUnverified},
		{"tid 0", &sharedFakeCommander{}, &sharedFakeThreads{tids: []uint32{0}}, AdoptionRefusedUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newTestProductPublisher(tc.cmd, tc.threads)
			_, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
			tc.threads.set(nil, true)
			var refused *ErrSharedAdoptionRefused
			if !errors.As(err, &refused) || refused.Reason != tc.reason {
				t.Fatalf("refusal %v, want reason %s", err, tc.reason)
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestProductPublisherAdoptionOwnFollowsKernel: Own comes from the kernel
// route marker (SE_ROUTE_ADOPTION_OWN), whatever the reason label, in the
// refusal and in the reported status.
func TestProductPublisherAdoptionOwnFollowsKernel(t *testing.T) {
	for _, own := range []bool{true, false} {
		for _, cmd := range []*sharedFakeCommander{
			{verifyCode: sharedProductRefused},
			{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, AdoptingFaults: 1}},
			{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, Unrooted: 2}},
		} {
			cmd.routeAdopting, cmd.routeOwn = true, own
			threads := &sharedFakeThreads{tids: []uint32{7, 9}}
			p, _ := newTestProductPublisher(cmd, threads)
			_, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
			var refused *ErrSharedAdoptionRefused
			if !errors.As(err, &refused) || refused.Own != own {
				t.Fatalf("kernel own %v: refusal %+v", own, err)
			}
			if st, ok := p.adoptionStatus(1); !ok || st.Own != own {
				t.Fatalf("kernel own %v: status %+v", own, st)
			}
			cmd.mu.Lock()
			cmd.routeAdopting = false
			cmd.mu.Unlock()
			threads.set(nil, true)
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestProductPublisherPendingByVerdict: the claims refused before a refused
// adoption's verdict (the route's adopting_faults, in no kernel cell) count
// in the node rate unless the kernel marked the verdict the container's own:
// own adds them to ADOPTION only; a node verdict, a route with no verdict
// (the quarantine did not set one: read again, so its later claims count
// too) and an unreadable marker at the verdict each add them to the node
// rate. The release folds them; the totals never fall.
func TestProductPublisherPendingByVerdict(t *testing.T) {
	for _, tc := range []struct {
		name           string
		own, node      bool
		errs           int
		grow           uint32 // claims after the verdict (no verdict set)
		wantNode, want uint64 // node, own
	}{
		{name: "own", own: true, want: 7},
		{name: "node", node: true, wantNode: 7},
		{name: "no verdict", grow: 3, wantNode: 10},
		{name: "unreadable marker", node: true, errs: 1, wantNode: 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, routeAdopting: true, routeOwn: tc.own, routeNode: tc.node, routeFaults: 7, adoptingErrs: tc.errs}
			threads := &sharedFakeThreads{tids: []uint32{7, 9}}
			p, _ := newTestProductPublisher(cmd, threads)
			_, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
			var refused *ErrSharedAdoptionRefused
			if !errors.As(err, &refused) || refused.Own != (tc.own && tc.errs == 0) {
				t.Fatalf("refusal %+v", err)
			}
			cmd.mu.Lock()
			cmd.routeFaults += tc.grow
			cmd.mu.Unlock()
			check := func(when string) {
				t.Helper()
				node, own, err := p.adoptionPendingRate()
				if err != nil || node != tc.wantNode || own != tc.want {
					t.Fatalf("%s: node %d own %d (%v), want node %d own %d", when, node, own, err, tc.wantNode, tc.want)
				}
			}
			check("latched")
			// The release folds the count before the withdrawal clears it.
			threads.set(nil, true)
			waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
			cmd.mu.Lock()
			cmd.routeAdopting, cmd.routeFaults = false, 0
			cmd.mu.Unlock()
			check("released")
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
	// A read error while a node count is held is an error, never 0.
	cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, routeAdopting: true, routeFaults: 4}
	threads := &sharedFakeThreads{tids: []uint32{7, 9}}
	p, _ := newTestProductPublisher(cmd, threads)
	if _, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
		t.Fatal("adoption not refused")
	}
	cmd.mu.Lock()
	cmd.adoptingErrs = 1
	cmd.mu.Unlock()
	if node, own, err := p.adoptionPendingRate(); err == nil {
		t.Fatalf("unreadable count: node %d own %d, no error", node, own)
	}
	cmd.mu.Lock()
	cmd.routeFaults = math.MaxUint32
	cmd.mu.Unlock()
	if node, _, err := p.adoptionPendingRate(); err == nil {
		t.Fatalf("saturated count: node %d, no error", node)
	}
	cmd.mu.Lock()
	cmd.routeAdopting, cmd.routeFaults = false, 0
	cmd.mu.Unlock()
	threads.set(nil, true)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestProductPublisherPendingNoReliableCount: a count that can never be
// known (saturated, or released with no good read) keeps the witness
// Unknown, also after the release deletes the slot's entry.
func TestProductPublisherPendingNoReliableCount(t *testing.T) {
	for _, tc := range []struct {
		name      string
		own, node bool
		errs      int
		faults    uint32
	}{
		// Audit releases before any poll; the verdict read and the
		// release's last read both fail.
		{name: "released unread", node: true, errs: 2, faults: 7},
		{name: "saturated own", own: true, faults: math.MaxUint32},
		{name: "saturated node", node: true, faults: math.MaxUint32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, routeAdopting: true, routeOwn: tc.own, routeNode: tc.node, routeFaults: tc.faults, adoptingErrs: tc.errs}
			threads := &sharedFakeThreads{tids: []uint32{7, 9}}
			p, _ := newTestProductPublisher(cmd, threads)
			if _, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
				t.Fatal("adoption not refused")
			}
			waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
			cmd.mu.Lock()
			cmd.routeAdopting, cmd.routeFaults = false, 0
			cmd.mu.Unlock()
			for range 2 {
				if node, own, err := p.adoptionPendingRate(); err == nil {
					t.Fatalf("released: node %d own %d, no error", node, own)
				}
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestProductPublisherPendingSlotReuse: a poll's read of a slot whose
// adoption is released, and whose slot is refused again, during the read
// is not applied to the new adoption's count.
func TestProductPublisherPendingSlotReuse(t *testing.T) {
	cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, routeAdopting: true, routeNode: true, routeFaults: 7}
	threads := &sharedFakeThreads{tids: []uint32{7, 9}}
	p, _ := newTestProductPublisher(cmd, threads)
	policy := SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}
	if _, err := p.Publish(t.Context(), 1, 12, policy, true, sharedTestInit); err == nil {
		t.Fatal("adoption not refused")
	}
	paused, resume := make(chan struct{}), make(chan struct{})
	var first atomic.Bool // only the poll's read pauses; the release's does not
	cmd.mu.Lock()
	cmd.adoptingHook = func() {
		if first.CompareAndSwap(false, true) {
			close(paused)
			<-resume
		}
	}
	cmd.mu.Unlock()
	type rate struct {
		node, own uint64
		err       error
	}
	polled := make(chan rate, 1)
	go func() { n, o, err := p.adoptionPendingRate(); polled <- rate{n, o, err} }()
	<-paused // the poll holds a read of 7 for the first adoption
	threads.set(nil, true)
	waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
	cmd.mu.Lock()
	cmd.routeFaults = 1
	cmd.mu.Unlock()
	threads.set([]uint32{7, 9}, false)
	if _, err := p.Publish(t.Context(), 1, 13, policy, true, sharedTestInit); err == nil {
		t.Fatal("second adoption not refused")
	}
	close(resume)
	if r := <-polled; r.err != nil || r.node != 8 || r.own != 0 {
		t.Fatalf("paused poll: node %d own %d (%v), want node 8", r.node, r.own, r.err)
	}
	if node, own, err := p.adoptionPendingRate(); err != nil || node != 8 || own != 0 {
		t.Fatalf("next poll: node %d own %d (%v), want node 8", node, own, err)
	}
	cmd.mu.Lock()
	cmd.routeAdopting, cmd.routeFaults = false, 0
	cmd.mu.Unlock()
	threads.set(nil, true)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProductPublisherRefusalReasons(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cmd    *sharedFakeCommander
		reason string
	}{
		{"identity", &sharedFakeCommander{verifyCode: sharedProductRefused}, AdoptionRefusedIdentity},
		{"exiting at verify", &sharedFakeCommander{verifyCode: sharedProductRefused, verifyExited: true}, AdoptionThreadExited},
		{"task refused", &sharedFakeCommander{taskCodes: map[uint32]uint32{9: sharedProductRefused}}, AdoptionRefusedTask},
		{"authentication", &sharedFakeCommander{taskCodes: map[uint32]uint32{7: sharedProductAuthFailed}}, AdoptionRefusedAuth},
		{"clone refused", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, AdoptingFaults: 1}}, AdoptionCloneRefused},
		// A claim refused while adopting is not the container's own reason
		// when the walk refused another task, or did not start (one bad
		// task, none iterated), or the cgroup was gone.
		{"clone refused and a task appeared", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 3, Adopted: 2, AdoptingFaults: 1, Bad: 1}}, AdoptionRefusedFinish},
		{"clone refused, walk not started", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Adopted: 2, AdoptingFaults: 1, Bad: 1}}, AdoptionRefusedFinish},
		{"clone refused, root unproven", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, AdoptingFaults: 1, Bad: 1}}, AdoptionRefusedFinish},
		{"clone refused and an exiting thread", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, AdoptingFaults: 1, Exiting: true, Bad: 1, ExitingCount: 1}}, AdoptionCloneRefused},
		{"thread exited", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 1, Adopted: 2}}, AdoptionThreadExited},
		{"exiting", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, Exiting: true, Bad: 1, ExitingCount: 1}}, AdoptionThreadExited},
		{"task appeared", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 3, Adopted: 2, Bad: 1}}, AdoptionRefusedFinish},
		{"exiting and another mismatch", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, Exiting: true, Bad: 2, ExitingCount: 1}}, AdoptionRefusedFinish},
		{"exited and appeared", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2, Bad: 1}}, AdoptionRefusedFinish},
		{"finish other", &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{Iterated: 2, Adopted: 2}}, AdoptionRefusedFinish},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.cmd
			cmd.quarantineMisses = 2
			threads := &sharedFakeThreads{tids: []uint32{7, 9}}
			p, _ := newTestProductPublisher(cmd, threads)
			_, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
			threads.set(nil, true) // the failed container is torn down
			var refused *ErrSharedAdoptionRefused
			if !errors.As(err, &refused) || refused.Reason != tc.reason || refused.Slot != 1 || refused.Cgroup != 12 {
				t.Fatalf("refusal %v, want reason %s", err, tc.reason)
			}
			waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			log := strings.Join(cmd.log(), ",")
			if strings.Count(log, "quarantine") != 3 || !strings.HasSuffix(log, "withdraw,recycle") {
				t.Fatalf("failure path %s", log)
			}
		})
	}
}

// TestProductPublisherStrictStaysLatchedUntilEmpty: a quarantined Strict
// route is never withdrawn while its cgroup has tasks, reports AdoptionStuck
// after 30 s, and is withdrawn and recycled (CONTENDED retried) once empty.
func TestProductPublisherStrictStaysLatchedUntilEmpty(t *testing.T) {
	cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, recycleCodes: []uint32{sharedProductRetry, sharedProductOK}}
	threads := &sharedFakeThreads{tids: []uint32{7}}
	p, elapsed := newTestProductPublisher(cmd, threads)
	defer p.Close()
	if _, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
		t.Fatal("refused adoption published")
	}
	waitFor(t, "AdoptionStuck", func() bool { st, _ := p.adoptionStatus(0); return st.Stuck })
	if elapsed() < sharedProductStuckAfter {
		t.Fatalf("stuck after %s", elapsed())
	}
	st, _ := p.adoptionStatus(0)
	if st.Reason != AdoptionRefusedIdentity || st.Cgroup != 11 || st.InitTGID != 7 || !st.Quarantined {
		t.Fatalf("status %+v", st)
	}
	if strings.Contains(strings.Join(cmd.log(), ","), "withdraw") {
		t.Fatal("Strict route withdrawn while its cgroup has tasks")
	}
	threads.set(nil, false)
	waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(0); return !reported })
	if log := strings.Join(cmd.log(), ","); !strings.HasSuffix(log, "withdraw,recycle,recycle") {
		t.Fatalf("release %s", log)
	}
}

// TestProductPublisherQuarantineIncompleteNeverOwn: an incomplete quarantine
// is a node reason even when the kernel marked the refusal own: the claims
// refused before the verdict count in the node rate, and neither the error
// nor the status reports it own.
func TestProductPublisherQuarantineIncompleteNeverOwn(t *testing.T) {
	cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, quarantineMisses: 1 << 20, routeAdopting: true, routeOwn: true, routeFaults: 7}
	threads := &sharedFakeThreads{tids: []uint32{7}}
	p, _ := newTestProductPublisher(cmd, threads)
	_, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
	var refused *ErrSharedAdoptionRefused
	if !errors.As(err, &refused) || refused.Reason != AdoptionRefusedQuarantined || refused.Own {
		t.Fatalf("refusal %+v", err)
	}
	if st, reported := p.adoptionStatus(0); !reported || st.Own || !st.Failed {
		t.Fatalf("status %+v %v", st, reported)
	}
	if node, own, err := p.adoptionPendingRate(); err != nil || node != 7 || own != 0 {
		t.Fatalf("pending node %d own %d (%v), want node 7 own 0", node, own, err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestProductPublisherQuarantineIncompleteStaysLatched: a quarantine that
// still misses entries after the bounded retries is not "done": the slot is
// marked failed and reported (AdoptionQuarantineIncomplete with the counts),
// and its route is never withdrawn or recycled, not even once the cgroup is
// empty, in Strict or Audit.
func TestProductPublisherQuarantineIncompleteStaysLatched(t *testing.T) {
	for _, class := range []uint32{2, 1} {
		cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, quarantineMisses: 1 << 20}
		threads := &sharedFakeThreads{tids: []uint32{7}}
		p, _ := newTestProductPublisher(cmd, threads)
		_, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: class, Fallback: 2, Rules: 1}, true, sharedTestInit)
		var refused *ErrSharedAdoptionRefused
		if !errors.As(err, &refused) || refused.Reason != AdoptionRefusedQuarantined ||
			!strings.Contains(err.Error(), "marked 1, missed 1") || !strings.Contains(err.Error(), AdoptionRefusedIdentity) {
			t.Fatalf("class %d: refusal %v", class, err)
		}
		st, reported := p.adoptionStatus(0)
		if !reported || !st.Failed || st.Quarantined || st.Reason != AdoptionRefusedQuarantined || st.Marked != 1 || st.Missed != 1 || st.InitTGID != 7 {
			t.Fatalf("class %d: status %+v %v", class, st, reported)
		}
		threads.set(nil, true) // even an emptied cgroup does not release it
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		log := strings.Join(cmd.log(), ",")
		if strings.Count(log, "quarantine") != sharedQuarantineAttempts || strings.Contains(log, "withdraw") || strings.Contains(log, "recycle") {
			t.Fatalf("class %d: failed slot path %s", class, log)
		}
		if _, reported := p.adoptionStatus(0); !reported {
			t.Fatalf("class %d: failed slot no longer reported", class)
		}
	}
}

// TestProductPublisherTeardownNeverWithdrawsLatched: Close during the Strict
// poll leaves the route latched (destroyed with the collection).
func TestProductPublisherTeardownNeverWithdrawsLatched(t *testing.T) {
	cmd := &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: sharedFinishDetail{AdoptingFaults: 1}}
	threads := &sharedFakeThreads{tids: []uint32{7}}
	p, _ := newTestProductPublisher(cmd, threads)
	if _, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
		t.Fatal("refused adoption published")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(cmd.log(), ","), "withdraw") {
		t.Fatal("latched Strict route withdrawn on teardown")
	}
	if st, reported := p.adoptionStatus(0); !reported || st.Reason != AdoptionCloneRefused {
		t.Fatalf("status %+v %v", st, reported)
	}
}

// TestProductPublisherAuditWithdrawsAtOnce: an Audit adoption failure
// withdraws without waiting for the cgroup to empty.
func TestProductPublisherAuditWithdrawsAtOnce(t *testing.T) {
	cmd := &sharedFakeCommander{verifyCode: sharedProductRefused}
	threads := &sharedFakeThreads{tids: []uint32{7, 8}}
	p, _ := newTestProductPublisher(cmd, threads)
	defer p.Close()
	if _, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
		t.Fatal("refused adoption published")
	}
	waitFor(t, "Audit release", func() bool { _, reported := p.adoptionStatus(0); return !reported })
	// Audit withdraws with its tasks present by design: no residual report.
	if slots, counts := p.adoptionReport(); len(slots) != 0 || counts[MigratedAfterRelease] != 0 {
		t.Fatalf("Audit release reported %+v %v", slots, counts)
	}
}

// TestProductPublisherMigratedAfterRelease (migrate-in residual): a task
// that migrates into a refused Strict slot's cgroup between the empty poll
// and the withdrawal runs under the WITHDRAWN (allowing) route. The release
// re-reads the cgroup after the withdrawal (G020 carryover: 3 reads over
// 250 ms, then once before the recycle) and reports the residual once,
// Degraded (MigratedAfterRelease), kept after the slot is recycled and
// counted; a cgroup still empty after the withdrawal reports nothing.
func TestProductPublisherMigratedAfterRelease(t *testing.T) {
	for _, tc := range []struct {
		name     string
		migrated bool
		gone     bool
		// from is the post-withdrawal read that first sees the task (1:
		// at once, 3: the window's last read, 4: the check before the
		// recycle); reads the post-withdrawal reads.
		from, reads int
	}{
		{"migrated in", true, false, 1, 1},
		{"migrated in late in the window", true, false, 3, 3},
		{"migrated in before the recycle", true, false, 4, 4},
		{"still empty", false, false, 0, 4},
		{"cgroup gone", false, true, 0, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &sharedFakeCommander{verifyCode: sharedProductRefused}
			threads := &sharedFakeThreads{tids: []uint32{7}}
			p, _ := newTestProductPublisher(cmd, threads)
			defer p.Close()
			withdrawn := func() bool { return strings.Contains(strings.Join(cmd.log(), ","), "withdraw") }
			var reads atomic.Int32 // post-withdrawal reads
			p.threads = func(slot uint32) ([]uint32, error) {
				if withdrawn() {
					if n := int(reads.Add(1)); tc.migrated && n >= tc.from {
						return []uint32{42}, nil // migrated in after the empty poll
					}
				}
				return threads.list(slot)
			}
			if _, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
				t.Fatal("refused adoption published")
			}
			threads.set(nil, tc.gone)
			waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(0); return !reported })
			if log := strings.Join(cmd.log(), ","); !strings.HasSuffix(log, "withdraw,recycle") {
				t.Fatalf("release %s", log)
			}
			if n := int(reads.Load()); n != tc.reads {
				t.Fatalf("%d post-withdrawal reads, want %d", n, tc.reads)
			}
			slots, counts := p.adoptionReport()
			if !tc.migrated {
				if len(slots) != 0 || counts[MigratedAfterRelease] != 0 {
					t.Fatalf("no migration, yet reported %+v %v", slots, counts)
				}
				return
			}
			if len(slots) != 1 || slots[0].Reason != MigratedAfterRelease || slots[0].Slot != 0 || slots[0].Cgroup != 11 ||
				slots[0].InitTGID != 7 || slots[0].Audit || counts[MigratedAfterRelease] != 1 || counts[AdoptionRefusedIdentity] != 1 {
				t.Fatalf("migrated residual %+v %v", slots, counts)
			}
			// The slot is recycled (no per-slot status: a new binding may
			// reuse it), the residual stays reported.
			if _, reported := p.adoptionStatus(0); reported {
				t.Fatal("residual attributed to the recycled slot")
			}
		})
	}
}

// TestProductPublisherDeadlineQuarantines: a canceled start (NRI deadline)
// stops issuing adopt_task, still quarantines, and never runs finish.
func TestProductPublisherDeadlineQuarantines(t *testing.T) {
	cmd := &sharedFakeCommander{quarantineMisses: 1}
	threads := &sharedFakeThreads{tids: []uint32{7, 8}, gone: true}
	p, _ := newTestProductPublisher(cmd, threads)
	defer p.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cmd.taskCodes = map[uint32]uint32{}
	threads.tids = []uint32{7, 8}
	threads.gone = false
	// Cancel after the first adopt_task by making the listing cancel.
	list := p.threads
	p.threads = func(slot uint32) ([]uint32, error) {
		tids, err := list(slot)
		cancel()
		return tids, err
	}
	_, err := p.Publish(ctx, 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
	var refused *ErrSharedAdoptionRefused
	if !errors.As(err, &refused) || refused.Reason != AdoptionRefusedDeadline {
		t.Fatalf("deadline refusal %v", err)
	}
	log := strings.Join(cmd.log(), ",")
	if strings.Contains(log, "task:") || strings.Contains(log, "finish") || !strings.Contains(log, "quarantine") {
		t.Fatalf("deadline path %s", log)
	}
}

func TestProductPublisherRevisionAndCodes(t *testing.T) {
	cmd := &sharedFakeCommander{reviseCode: sharedProductRetry, withdrawCode: sharedProductLatched}
	p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
	defer p.Close()
	if _, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, false, SharedInitIdentity{}); !errors.Is(err, ErrSharedRetryableRefusal) || !strings.Contains(err.Error(), "retryable") {
		t.Fatalf("revision: %v", err)
	}
	if err := p.Withdraw(t.Context(), 0, 11); !errors.Is(err, ErrSharedNativeUnavailable) {
		t.Fatalf("latched withdraw: %v", err)
	}
	cmd.withdrawCode = sharedProductReused
	if err := p.Withdraw(t.Context(), 0, 11); !errors.Is(err, ErrSharedBindingWithdrawn) {
		t.Fatalf("reused withdraw: %v", err)
	}
	if _, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, SharedInitIdentity{TGID: 7}); err == nil || len(cmd.log()) != 3 {
		t.Fatalf("incomplete identity published: %v %v", err, cmd.log())
	}
}

// TestProductPublisherRecycleUncleanAndRevisionRefusal: recycle code 6
// (UNCLEAN) keeps the slot occupied and is retried like a contended recycle;
// a refused revision (code 2: another policy UID) is terminal.
func TestProductPublisherRecycleUncleanAndRevisionRefusal(t *testing.T) {
	cmd := &sharedFakeCommander{recycleCodes: []uint32{sharedProductRecycleUnclean}, reviseCode: sharedProductRefused}
	p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
	defer p.Close()
	if err := p.Recycle(t.Context(), 0, 11); !errors.Is(err, errSharedRecycleContended) {
		t.Fatalf("UNCLEAN recycle: %v, want a retry", err)
	}
	if err := p.Recycle(t.Context(), 0, 11); err != nil {
		t.Fatalf("clean recycle: %v", err)
	}
	_, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, false, SharedInitIdentity{})
	if err == nil || !strings.Contains(err.Error(), "changes the policy UID, class, root role or root epoch") || errors.Is(err, ErrSharedRetryableRefusal) || strings.Contains(err.Error(), "retryable") {
		t.Fatalf("refused revision: %v", err)
	}
	// The poller's release retries UNCLEAN until the recycle is clean.
	cmd.recycleCodes = []uint32{sharedProductRecycleUnclean, sharedProductRecycleUnclean, sharedProductOK}
	p.release(t.Context(), 4, 11)
	if n := strings.Count(strings.Join(cmd.log(), ","), "recycle"); n != 5 {
		t.Fatalf("%d recycles, want 2 + 3", n)
	}
}

// TestProductPublisherUnconfirmedFirstPublishLatches (review M2): a first
// publication with an unknown outcome latches the slot: reported Degraded
// (PublishUnconfirmed, failed), counted, never adopted, withdrawn or
// recycled before node teardown.
func TestProductPublisherUnconfirmedFirstPublishLatches(t *testing.T) {
	cmd := &sharedFakeCommander{publishErr: &ErrSharedPublishUnknown{Slot: 2, Cgroup: 11, Scope: 0x5c09e, Err: fmt.Errorf("lost: %w", errSharedPublishUnknown)}}
	p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{tids: []uint32{7}})
	_, err := p.Publish(t.Context(), 2, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
	var unknown *ErrSharedPublishUnknown
	if !errors.Is(err, errSharedPublishUnknown) || !errors.As(err, &unknown) || unknown.Scope != 0x5c09e {
		t.Fatalf("publish: %v", err)
	}
	st, reported := p.adoptionStatus(2)
	if !reported || st.Reason != PublishUnconfirmed || !st.Failed || st.Cgroup != 11 {
		t.Fatalf("status %+v %v", st, reported)
	}
	if err := p.Withdraw(t.Context(), 2, 11); !errors.Is(err, ErrSharedNativeUnavailable) {
		t.Fatalf("withdraw of a latched slot: %v", err)
	}
	if err := p.Recycle(t.Context(), 2, 11); !errors.Is(err, ErrSharedNativeUnavailable) {
		t.Fatalf("recycle of a latched slot: %v", err)
	}
	if _, counts := p.adoptionReport(); counts[PublishUnconfirmed] != 1 {
		t.Fatalf("counters %v", counts)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if log := strings.Join(cmd.log(), ","); log != "publish" {
		t.Fatalf("commands %s, want only the publish", log)
	}
}

// TestProductPublisherUnarmedIsTerminal: code 7 (the image's configuration
// is not installed, hooks unarmed) is a terminal control fault: never
// retried, wrapping ErrSharedNativeUnavailable, on a first publication, a
// revision and at verify.
func TestProductPublisherUnarmedIsTerminal(t *testing.T) {
	cmd := &sharedFakeCommander{publish: sharedProductUnarmed, reviseCode: sharedProductUnarmed}
	p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{tids: []uint32{7}})
	defer p.Close()
	for name, first := range map[string]bool{"first": true, "revision": false} {
		_, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, first, sharedTestInit)
		if !errors.Is(err, ErrSharedNativeUnavailable) || !strings.Contains(err.Error(), "hooks not armed") || errors.Is(err, ErrSharedRetryableRefusal) || strings.Contains(err.Error(), "retryable") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if strings.Count(strings.Join(cmd.log(), ","), "publish") != 1 {
		t.Fatalf("an unarmed publication was retried: %v", cmd.log())
	}
	cmd2 := &sharedFakeCommander{verifyCode: sharedProductUnarmed}
	p2, _ := newTestProductPublisher(cmd2, &sharedFakeThreads{tids: []uint32{7}})
	defer p2.Close()
	_, err := p2.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit)
	if !errors.Is(err, ErrSharedNativeUnavailable) || !strings.Contains(err.Error(), "hooks not armed") {
		t.Fatalf("unarmed verify: %v", err)
	}
}

// hangingRecycle is a commander whose recycle runs until its context ends.
type hangingRecycle struct {
	*sharedFakeCommander
	started chan struct{}
}

func (c *hangingRecycle) recycle(ctx context.Context, _ uint32) (uint32, error) {
	close(c.started)
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
	}
	return 0, errors.New("recycle ended")
}

// TestProductPublisherCloseEndsPollerRecycle: Close ends the recycle of a
// refused adoption's poller (fail runs it under a context Close does not
// cancel) instead of waiting for it.
func TestProductPublisherCloseEndsPollerRecycle(t *testing.T) {
	p, _ := newTestProductPublisher(&sharedFakeCommander{}, &sharedFakeThreads{})
	cmd := &hangingRecycle{sharedFakeCommander: &sharedFakeCommander{}, started: make(chan struct{})}
	p.cmd = cmd
	p.pollers.Add(1)
	go func() {
		defer p.pollers.Done()
		p.release(context.WithoutCancel(p.pollCtx), 0, 11)
	}()
	<-cmd.started
	start := time.Now()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Close took %v", took)
	}
}

// An unreadable slot makes the poll Unknown, but other slots' verdicts
// may be the only reliable counts available when those slots are released.
func TestProductPublisherPendingPartialRead(t *testing.T) {
	cmd := &sharedFakeCommander{routeAdopting: true, routeNode: true, routeFaults: 7, adoptingErrs: 1}
	p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
	defer p.Close()
	p.mu.Lock()
	p.countPendingLocked(1, false, false, 0)
	p.countPendingLocked(2, false, false, 0)
	p.mu.Unlock()

	if _, _, err := p.adoptionPendingRate(); err == nil {
		t.Fatal("expected an unreadable slot to fail the poll")
	}
	// The fake fails the first read regardless of map iteration order.
	// Exactly one slot should now have a reliable final count.
	var good uint32
	for slot, e := range p.pending {
		if e.final {
			if good != 0 || e.seen != 7 {
				t.Fatalf("unexpected final count for slot %d: %+v", slot, e)
			}
			good = slot
		}
	}
	if good == 0 {
		t.Fatal("poll discarded the other slot's final count")
	}
	cmd.adoptingErrs = 1
	p.foldPending(good)
	if node, own, err := p.adoptionPendingRate(); err != nil || node != 14 || own != 0 {
		t.Fatalf("after recovery: node %d own %d (%v), want node 14", node, own, err)
	}
}
