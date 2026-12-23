// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"os"
	"sync"
	"testing"
	"time"
)

// readableLeakCommander sets up slot 0 so a due leak poll reads every input:
// ACTIVE route, readable accounts, taskCookies occupied TASK charges with no
// owner (no locator), all WORK charges free and an empty owner meta map. With
// no owner, held == len(taskCookies).
func readableLeakCommander(scope uint64, taskCookies []uint64, exitTombstones, gauge uint64) *productCommander {
	c := &productCommander{profile: SharedProfile{
		Bindings: 1, Tasks: 4, PerBinding: SharedQuota{Tasks: 4, Scratch: 4}, ExitTombstones: exitTombstones,
	}}
	c.classChange = true
	c.routes = sharedFakeMap{0: sharedRouteBytes(1, 0xc0, scope, 1, sharedTestRouteActive)}
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 2, 0, 0, scope)}
	c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	c.exitAccounts = sharedFakeMap{0: sharedU64(gauge)}
	c.exitOverflow = sharedFakeMap{0: sharedExitOverflowRaw(0, 0)}
	tc, wc := sharedFakeMap{}, sharedFakeMap{}
	for i := uint32(0); i < 4; i++ {
		if uint64(i) < uint64(len(taskCookies)) {
			tc[i] = sharedTaskChargeRaw(taskCookies[i], scope)
		} else {
			tc[i] = make([]byte, sharedTaskChargeBytes) // cookie 0: free
		}
		wc[i] = make([]byte, sharedWorkChargeBytes) // all WORK free
	}
	c.taskCharges, c.workCharges, c.taskMeta = tc, wc, sharedFakeMap{}
	return c
}

// TestRunLeakChecksRefusalThenLeak drives the whole path: a refusal burst opens
// the due window, then three readable polls agree on a real leak of 2 TASK
// charges. The census is injected, so no command transport is needed.
func TestRunLeakChecksRefusalThenLeak(t *testing.T) {
	const scope = 0x100
	c := readableLeakCommander(scope, []uint64{1, 2}, 10, 0)
	t0 := time.Unix(2_000_000, 0)
	// Tick 1: a refusal burst (0 -> 5). No check is due before the first sample.
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	c.runLeakChecks(context.Background(), t0)
	if rep, _ := c.leakReport(0, scope); rep.state == SharedLeakChecked {
		t.Fatal("tick1: a check cannot be due before the first refusal is recorded")
	}
	// Ticks 2-4: due; three readable polls agree.
	for i := 1; i <= 3; i++ {
		c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
	}
	rep, _ := c.leakReport(0, scope)
	if rep.state != SharedLeakChecked || rep.suspected != 2 || rep.unreaped != 0 {
		t.Fatalf("after the burst: state %v suspected %d unreaped %d, want Checked 2 0", rep.state, rep.suspected, rep.unreaped)
	}
}

// TestRunLeakChecksUnreapedHoldThroughReap pins: with the exit gauge at its
// share the held TASKs are unreaped processes (ExecTaskLimit), not a leak; after
// one child is reaped (gauge drops, one charge frees) the latch holds, so the
// remaining held TASK stays unreaped and is not reclassified as a leak.
func TestRunLeakChecksUnreapedHoldThroughReap(t *testing.T) {
	const scope = 0x200
	c := readableLeakCommander(scope, []uint64{1, 2}, 2, 2) // share 2, gauge at share
	t0 := time.Unix(3_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	for i := 1; i <= 3; i++ {
		c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
	}
	if rep, _ := c.leakReport(0, scope); rep.unreaped != 2 || rep.suspected != 0 {
		t.Fatalf("gauge at share: unreaped %d suspected %d, want 2 0 (unreaped, not a leak)", rep.unreaped, rep.suspected)
	}
	// One child reaped: the gauge drops below the share and one TASK charge frees.
	c.exitAccounts = sharedFakeMap{0: sharedU64(0)}
	c.taskCharges.(sharedFakeMap)[1] = make([]byte, sharedTaskChargeBytes) // cookie 2 gone -> held 1
	for i := 4; i <= 6; i++ {
		c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
	}
	if rep, _ := c.leakReport(0, scope); rep.unreaped != 1 || rep.suspected != 0 {
		t.Fatalf("after one reap: unreaped %d suspected %d, want 1 0 (latch holds, not a leak)", rep.unreaped, rep.suspected)
	}
}

// TestRunLeakChecksUnreadableOwnerMeta: three unreadable polls in a row agree
// Unreadable; a single unreadable poll between readable ones only breaks the
// agreement and leaves the report unchanged. The unreadable input is the owner
// meta of an OWNED TASK charge.
func TestRunLeakChecksUnreadableOwnerMeta(t *testing.T) {
	const scope = 0x300
	c := readableLeakCommander(scope, []uint64{1, 2}, 10, 0)
	t0 := time.Unix(4_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	for i := 1; i <= 3; i++ {
		c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.suspected != 2 {
		t.Fatalf("want Checked 2 before the owner meta fails, got %v %d", rep.state, rep.suspected)
	}
	// Charge 1 is now OWNED and names meta slot 3, which cannot be read.
	c.taskCharges.(sharedFakeMap)[0] = sharedOwnedTaskChargeRaw(1, scope, 1<<14|3)
	// One unreadable poll: agreement breaks, the report is unchanged.
	c.runLeakChecks(context.Background(), t0.Add(4*time.Second))
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.suspected != 2 {
		t.Fatalf("one unreadable poll must leave the report unchanged, got %v %d", rep.state, rep.suspected)
	}
	// Two more: three unreadable in a row agree Unreadable.
	c.runLeakChecks(context.Background(), t0.Add(5*time.Second))
	c.runLeakChecks(context.Background(), t0.Add(6*time.Second))
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakUnreadable {
		t.Fatalf("three unreadable polls must agree Unreadable, got %v", rep.state)
	}
}

const (
	sharedTestRouteActive    = 2
	sharedTestRouteWithdrawn = 3
)

func sharedRouteBytes(incarnation uint32, cgroup, scope, generation uint64, phase uint32) []byte {
	b := make([]byte, sharedProductRouteAnchorBytes)
	binary.LittleEndian.PutUint32(b[4:], incarnation)
	binary.LittleEndian.PutUint64(b[8:], cgroup)
	binary.LittleEndian.PutUint64(b[16:], scope)
	binary.LittleEndian.PutUint64(b[24:], generation)
	binary.LittleEndian.PutUint32(b[60:], phase)
	return b
}

func sharedRootBytes(scope, refusedTask, refusedWork uint64) []byte {
	b := make([]byte, sharedProductBindingRootBytes)
	binary.LittleEndian.PutUint64(b[0:], scope)
	binary.LittleEndian.PutUint64(b[48:], refusedTask)
	binary.LittleEndian.PutUint64(b[56:], refusedWork)
	return b
}

func sharedU64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

// TestRunLeakChecksFreeVsReadError: a FREE route (route() returns
// ErrSharedRouteFree) drops the watch; any other read error keeps it. Fails
// before the fix that distinguished the two (a FREE route was a bare continue).
func TestRunLeakChecksFreeVsReadError(t *testing.T) {
	c := sharedLeakTestCommander()
	c.profile.Bindings = 2
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: 0xA}, 1: {scope: 0xB}}
	// slot 0: phase 0 = FREE. slot 1: absent = read error.
	c.routes = sharedFakeMap{0: sharedRouteBytes(1, 0, 0xA, 1, 0)}
	c.runLeakChecks(context.Background(), time.Now())
	if _, ok := c.leaks[0]; ok {
		t.Error("a FREE route must drop the watch")
	}
	if _, ok := c.leaks[1]; !ok {
		t.Error("a route read error must keep the watch")
	}
}

// TestRunLeakChecksWithdrawnHold: a WITHDRAWN route whose TASK account is still
// used keeps the watch and marks it withdrawn (exposed at node level); when
// both accounts are empty the range is released and the watch drops.
func TestRunLeakChecksWithdrawnHold(t *testing.T) {
	const scope = 0xC
	c := sharedLeakTestCommander()
	c.profile.Bindings = 1
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, report: sharedLeakReport{suspected: 2, state: SharedLeakChecked}}}
	c.routes = sharedFakeMap{0: sharedRouteBytes(1, 0xc0, scope, 1, sharedTestRouteWithdrawn)}
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 1, 0, 0, scope)}
	c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	c.runLeakChecks(context.Background(), time.Now())
	w, ok := c.leaks[0]
	if !ok || !w.withdrawn {
		t.Fatal("withdrawn route with used>0 must keep the watch and mark it withdrawn")
	}
	if held := c.heldLeaks(); len(held) != 1 || !held[0].Withdrawn || held[0].Suspected != 2 {
		t.Errorf("heldLeaks = %+v, want one withdrawn entry with suspected 2", held)
	}
	// Both accounts empty: the range is released.
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	c.runLeakChecks(context.Background(), time.Now())
	if _, ok := c.leaks[0]; ok {
		t.Error("withdrawn route with both accounts empty must drop the watch")
	}
}

// TestObserveBindingLeakRefusalWithoutCensus: with no class-change census the
// limit reasons still report (RefusedTaskActive), the leak poll stays NotDue,
// and a refusal that does not move again drops out of the active window after
// sharedRefusalWindow (the stored move time, not every tick).
func TestObserveBindingLeakRefusalWithoutCensus(t *testing.T) {
	const scope = 0xD
	c := sharedLeakTestCommander()
	c.profile.Bindings = 1
	c.classChange = false
	c.routes = sharedFakeMap{0: sharedRouteBytes(1, 0xc0, scope, 1, sharedTestRouteActive)}
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 5, 0, 0, scope)}
	c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	t0 := time.Unix(1_000_000, 0)
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)} // 0 -> 5: a move
	c.runLeakChecks(context.Background(), t0)
	if rep, _ := c.leakReport(0, scope); !rep.refusedTaskActive || rep.refusedWorkActive {
		t.Fatalf("tick1: refusedTask %v work %v, want true false", rep.refusedTaskActive, rep.refusedWorkActive)
	}
	// No further move, within the window: still active; the stored move time
	// stays at t0 (it must not advance every tick, or due lasts too long).
	c.runLeakChecks(context.Background(), t0.Add(30*time.Second))
	if w := c.leaks[0]; !w.taskAt.Equal(t0) {
		t.Errorf("taskAt = %v, want the move time %v (not the current tick)", w.taskAt, t0)
	}
	if rep, _ := c.leakReport(0, scope); !rep.refusedTaskActive {
		t.Error("tick2 within the window: still active")
	}
	// Past the window with no move: no longer active.
	c.runLeakChecks(context.Background(), t0.Add(sharedRefusalWindow+time.Second))
	if rep, _ := c.leakReport(0, scope); rep.refusedTaskActive {
		t.Error("tick3 past the window with no move: not active")
	}
}

// TestObserveBindingLeakStalledActive: refusals BPF counted while the reaper
// was stalled make the binding stalledActive for the refusal window; own-limit
// refusals alone do not.
func TestObserveBindingLeakStalledActive(t *testing.T) {
	const scope = 0xF
	c := sharedLeakTestCommander()
	c.profile.Bindings = 1
	c.classChange = false
	c.routes = sharedFakeMap{0: sharedRouteBytes(1, 0xc0, scope, 1, sharedTestRouteActive)}
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 5, 0, 0, scope)}
	c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	root := func(refused, stalled uint64) []byte {
		b := sharedRootBytes(scope, refused, 0)
		binary.LittleEndian.PutUint64(b[64:], stalled)
		return b
	}
	t0 := time.Unix(1_000_000, 0)
	c.roots = sharedFakeMap{0: root(5, 0)} // own-limit only
	c.runLeakChecks(context.Background(), t0)
	if rep, _ := c.leakReport(0, scope); !rep.refusedTaskActive || rep.stalledActive {
		t.Fatalf("own limit: refused %v stalled %v, want true false", rep.refusedTaskActive, rep.stalledActive)
	}
	c.roots = sharedFakeMap{0: root(9, 4)} // 4 more, all while stalled
	c.runLeakChecks(context.Background(), t0.Add(time.Second))
	if rep, _ := c.leakReport(0, scope); !rep.refusedTaskActive || !rep.stalledActive {
		t.Fatalf("stalled: refused %v stalled %v, want true true", rep.refusedTaskActive, rep.stalledActive)
	}
	c.runLeakChecks(context.Background(), t0.Add(time.Second+sharedRefusalWindow+time.Second))
	if rep, _ := c.leakReport(0, scope); rep.stalledActive {
		t.Error("past the window with no move: not stalled")
	}
}

// sharedSeqMap answers each lookup with the next value of seq, then the last
// one: a counter record that BPF moves between two reads.
type sharedSeqMap struct {
	mu  sync.Mutex
	seq [][]byte
}

func (m *sharedSeqMap) LookupBytes(interface{}) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.seq[0]
	if len(m.seq) > 1 {
		m.seq = m.seq[1:]
	}
	return b, nil
}

// TestObserveBindingLeakOneRootRead: a stalled refusal that lands between two
// reads of the anchor must not make the stall window active without the
// refusal window. All four counts come from one read, so each tick sees the
// refusal and its stalled part together or neither.
func TestObserveBindingLeakOneRootRead(t *testing.T) {
	const scope = 0xD
	c := sharedLeakTestCommander()
	c.profile.Bindings = 1
	c.classChange = false
	c.routes = sharedFakeMap{0: sharedRouteBytes(1, 0xc0, scope, 1, sharedTestRouteActive)}
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 5, 0, 0, scope)}
	c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	root := func(refused, stalled uint64) []byte {
		b := sharedRootBytes(scope, refused, 0)
		binary.LittleEndian.PutUint64(b[64:], stalled)
		return b
	}
	c.roots = &sharedSeqMap{seq: [][]byte{root(0, 0), root(1, 1)}}
	t0 := time.Unix(1_000_000, 0)
	for i, want := range []bool{false, true} {
		c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
		rep, _ := c.leakReport(0, scope)
		if rep.stalledActive != rep.refusedTaskActive || rep.stalledActive != want {
			t.Fatalf("tick %d: refused %v stalled %v, want both %v", i, rep.refusedTaskActive, rep.stalledActive, want)
		}
	}
}

// TestObserveBindingLeakGaugeLatch: the exit gauge is read every ACTIVE tick and
// latches at its share, even with no leak check due, so a child reaped before an
// agreement does not turn standing unreaped processes into a leak.
func TestObserveBindingLeakGaugeLatch(t *testing.T) {
	const scope = 0xE
	c := sharedLeakTestCommander()
	c.profile.Bindings = 1
	c.profile.ExitTombstones = 4 // share = 4 / 1 binding
	c.classChange = false
	c.routes = sharedFakeMap{0: sharedRouteBytes(1, 0xc0, scope, 1, sharedTestRouteActive)}
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 1, 0, 0, scope)}
	c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	c.exitAccounts = sharedFakeMap{0: sharedU64(4)} // at the share
	c.runLeakChecks(context.Background(), time.Now())
	if rep, _ := c.leakReport(0, scope); !rep.unreapedLatch {
		t.Error("a gauge at its share must latch, even with no check due")
	}
}

// sharedFakeMap is a per-key sharedBytesMap for the collector tests.
type sharedFakeMap map[uint32][]byte

func (f sharedFakeMap) LookupBytes(key interface{}) ([]byte, error) {
	if b, ok := f[key.(uint32)]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func sharedTaskChargeRaw(cookie, scope uint64) []byte {
	b := make([]byte, sharedTaskChargeBytes)
	binary.LittleEndian.PutUint64(b[0:], cookie)
	binary.LittleEndian.PutUint64(b[16:], scope)
	return b
}

func sharedWorkChargeRaw(cookie, scope, ownerLocator, ownerCookie uint64, state, ownerSlot uint32) []byte {
	b := make([]byte, sharedWorkChargeBytes)
	binary.LittleEndian.PutUint64(b[0:], cookie)
	binary.LittleEndian.PutUint64(b[16:], scope)
	binary.LittleEndian.PutUint64(b[24:], ownerLocator)
	binary.LittleEndian.PutUint64(b[32:], ownerCookie)
	binary.LittleEndian.PutUint32(b[44:], state)
	binary.LittleEndian.PutUint32(b[48:], ownerSlot)
	return b
}

func sharedTaskMetaRaw(phase uint32, locator, cookie, accountScope uint64, cwSlot, cwOwned uint32, cwCookie uint64) []byte {
	b := make([]byte, 128)
	binary.LittleEndian.PutUint32(b[4:], phase)
	binary.LittleEndian.PutUint64(b[8:], locator)
	binary.LittleEndian.PutUint64(b[16:], cookie)
	binary.LittleEndian.PutUint64(b[56:], accountScope)
	binary.LittleEndian.PutUint32(b[88:], cwSlot)
	binary.LittleEndian.PutUint32(b[92:], cwOwned)
	binary.LittleEndian.PutUint64(b[96:], cwCookie)
	return b
}

func TestSharedRefusalActive(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	within := now.Add(-sharedRefusalWindow + time.Second)
	past := now.Add(-sharedRefusalWindow - time.Second)
	tests := []struct {
		name           string
		prev, cur      uint64
		prevAt         time.Time
		wantActive     bool
		wantMovedIsNow bool
	}{
		{"first sample at limit (baseline 0)", 0, 5, time.Time{}, true, true},
		{"first sample no refusal", 0, 0, time.Time{}, false, false},
		{"moved up", 3, 7, within, true, true},
		{"no move, within window", 7, 7, within, true, false},
		{"no move, past window", 7, 7, past, false, false},
		{"counter reset is a fresh move", 7, 2, within, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			active, moved := sharedRefusalActive(tt.prev, tt.cur, tt.prevAt, now)
			if active != tt.wantActive {
				t.Errorf("active = %v, want %v", active, tt.wantActive)
			}
			if tt.wantMovedIsNow && !moved.Equal(now) {
				t.Errorf("moved = %v, want now", moved)
			}
			if !tt.wantMovedIsNow && !moved.Equal(tt.prevAt) {
				t.Errorf("moved = %v, want unchanged", moved)
			}
		})
	}
}

func TestSharedLeakDue(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	if sharedLeakDue(time.Time{}, now, 0, SharedLeakNotDue, false) {
		t.Error("no refusal, nothing suspected: not due")
	}
	if !sharedLeakDue(now.Add(-time.Minute), now, 0, SharedLeakNotDue, false) {
		t.Error("refusal 1 min ago (< 5 min window): due")
	}
	if sharedLeakDue(now.Add(-sharedLeakDueWindow-time.Second), now, 0, SharedLeakNotDue, false) {
		t.Error("refusal past the window, nothing suspected: not due")
	}
	if !sharedLeakDue(now.Add(-time.Hour), now, 3, SharedLeakChecked, false) {
		t.Error("still suspected: stays due after the window")
	}
	if !sharedLeakDue(time.Time{}, now, 0, SharedLeakUnreadable, false) {
		t.Error("last report unreadable: stays due")
	}
	if sharedLeakDue(time.Time{}, now, 0, SharedLeakChecked, false) {
		t.Error("Checked with 0 suspected is not itself a reason to stay due")
	}
	if !sharedLeakDue(now.Add(-time.Hour), now, 0, SharedLeakChecked, true) {
		t.Error("held unreaped TASKs watched: stays due after the window")
	}
}

func TestSharedLeakAgree(t *testing.T) {
	readable := func(task []uint64, work []uint64) sharedLeakPoll {
		p := sharedLeakPoll{kind: sharedPollReadable, taskCookies: map[uint64]struct{}{}, unnamedWork: map[uint64]struct{}{}}
		for _, c := range task {
			p.taskCookies[c] = struct{}{}
		}
		for _, w := range work {
			p.unnamedWork[w] = struct{}{}
		}
		return p
	}
	notDue := sharedLeakPoll{kind: sharedPollNotDue}
	unread := sharedLeakPoll{kind: sharedPollUnreadable}

	if _, _, _, _, ok := sharedLeakAgree([]sharedLeakPoll{readable(nil, nil), readable(nil, nil)}); ok {
		t.Error("two polls must not agree")
	}
	// Same ownerless TASK cookie {9} and unnamed WORK cookie {40} in all 3
	// polls -> held 1, workLeak 1.
	p := readable([]uint64{9}, []uint64{40})
	st, held, work, anyHeld, ok := sharedLeakAgree([]sharedLeakPoll{p, p, p})
	if !ok || st != SharedLeakChecked || held != 1 || work != 1 || !anyHeld {
		t.Errorf("same cookies 3x: state %v held %d work %d anyHeld %v ok %v, want Checked 1 1 true true", st, held, work, anyHeld, ok)
	}
	// Different unnamed WORK cookie each poll (a charge finishing, another
	// starting): intersection empty -> no WORK leak. TASK turnover likewise.
	turnover := []sharedLeakPoll{
		readable([]uint64{1}, []uint64{41}),
		readable([]uint64{2}, []uint64{42}),
		readable([]uint64{3}, []uint64{43}),
	}
	if st, held, work, anyHeld, ok := sharedLeakAgree(turnover); !ok || st != SharedLeakChecked || held != 0 || work != 0 || !anyHeld {
		t.Errorf("turnover: state %v held %d work %d anyHeld %v, want Checked 0 0 true", st, held, work, anyHeld)
	}
	// A failed read among readable polls restarts the count: no agreement.
	if _, _, _, _, ok := sharedLeakAgree([]sharedLeakPoll{p, unread, p}); ok {
		t.Error("readable, unreadable, readable must not agree (count restarts)")
	}
	// Three unreadable in a row agree -> Unreadable.
	if st, _, _, _, ok := sharedLeakAgree([]sharedLeakPoll{unread, unread, unread}); !ok || st != SharedLeakUnreadable {
		t.Errorf("three unreadable: state %v ok %v, want Unreadable true", st, ok)
	}
	// Three not-due in a row clear to NotDue.
	if st, _, _, _, ok := sharedLeakAgree([]sharedLeakPoll{notDue, notDue, notDue}); !ok || st != SharedLeakNotDue {
		t.Errorf("three not-due: state %v ok %v, want NotDue true", st, ok)
	}
}

func TestSharedReadOpaqueAccountEmptyVsUnknown(t *testing.T) {
	const scope = 0x1234
	// An all-zero account is this binding's EMPTY account: known, zeros.
	empty := sharedOpaqueAccountBytes(40, 0, 0, 0, 0)
	if u, f, known := sharedReadOpaqueAccount(sharedAccountFakeMap{raw: empty}, 1, scope); !known || u != 0 || f != 0 {
		t.Errorf("empty account: used %d fault %d known %v, want 0 0 true", u, f, known)
	}
	// A different non-zero scope is another incarnation: unknown.
	other := sharedOpaqueAccountBytes(40, 5, 0, 0, scope+1)
	if _, _, known := sharedReadOpaqueAccount(sharedAccountFakeMap{raw: other}, 1, scope); known {
		t.Error("a different non-zero scope must be unknown")
	}
}

func sharedLeakTestCommander() *productCommander {
	return &productCommander{profile: SharedProfile{Bindings: 2, PerBinding: SharedQuota{Tasks: 4, Scratch: 4}}}
}

func TestPollUnnamedWork(t *testing.T) {
	const scope = 0xABC
	c := sharedLeakTestCommander()
	// slot 0 block is WORK indices [0,4). Index 0: owner names it (waiting exec,
	// not a leak). Index 1: owner is live but names another charge (a leak).
	// A BPF array is dense: the unused block slots read as FREE (cookie 0), not
	// as missing. The test map must mirror that.
	c.workCharges = sharedFakeMap{
		0: sharedWorkChargeRaw(0x40, scope, 0x111, 0xAA1, 2 /*OWNED*/, 7),
		1: sharedWorkChargeRaw(0x41, scope, 0x222, 0xAA2, 2, 8),
		2: make([]byte, sharedWorkChargeBytes),
		3: make([]byte, sharedWorkChargeBytes),
	}
	c.taskMeta = sharedFakeMap{
		7: sharedTaskMetaRaw(sharedTaskMetaLive, 0x111, 0xAA1, scope, 0 /*cwSlot*/, 1 /*owned*/, 0x40 /*cwCookie*/),
		8: sharedTaskMetaRaw(sharedTaskMetaLive, 0x222, 0xAA2, scope, 2 /*names idx 2, not 1*/, 1, 0x99),
	}
	unnamed, faulted, ok := c.pollUnnamedWork(0, scope)
	if !ok || faulted {
		t.Fatalf("ok %v faulted %v, want true false", ok, faulted)
	}
	if _, leak := unnamed[0x40]; leak {
		t.Error("the waiting exec's named WORK charge 0x40 must not be a leak")
	}
	if _, leak := unnamed[0x41]; !leak {
		t.Error("the unnamed WORK charge 0x41 must be a leak")
	}
	// A FAULT_HELD charge means a faulted account: the check is skipped.
	c.workCharges = sharedFakeMap{0: sharedWorkChargeRaw(0x40, scope, 1, 1, 4 /*FAULT_HELD*/, 7)}
	if _, faulted, _ := c.pollUnnamedWork(0, scope); !faulted {
		t.Error("a FAULT_HELD charge must report faulted")
	}
	// An occupied charge of another scope is a stale read: unreadable.
	c.workCharges = sharedFakeMap{0: sharedWorkChargeRaw(0x40, scope+1, 1, 1, 2, 7)}
	if _, _, ok := c.pollUnnamedWork(0, scope); ok {
		t.Error("an occupied charge of another scope must be unreadable")
	}
}

func TestApplyUnreapedShare(t *testing.T) {
	// Latch set (the per-tick gauge read saw a full share): held TASKs are
	// unreaped processes (ExecTaskLimit), only WORK is a suspected leak.
	r := sharedLeakReport{state: SharedLeakChecked, unreapedLatch: true}
	applyUnreapedShare(&r, 3, 1, true)
	if r.unreaped != 3 || r.suspected != 1 {
		t.Errorf("latched: unreaped %d suspected %d, want 3 1", r.unreaped, r.suspected)
	}
	// No latch: every held identity is a suspected leak.
	r = sharedLeakReport{state: SharedLeakChecked}
	applyUnreapedShare(&r, 3, 1, true)
	if r.unreaped != 0 || r.suspected != 4 {
		t.Errorf("no latch: unreaped %d suspected %d, want 0 4", r.unreaped, r.suspected)
	}
	// An agreed readable result in which no poll held a TASK clears the latch
	// (they were reaped).
	r = sharedLeakReport{state: SharedLeakChecked, unreapedLatch: true}
	applyUnreapedShare(&r, 0, 0, false)
	if r.unreapedLatch {
		t.Error("agreed readable, no held TASK in any poll, must clear the latch")
	}
	// An empty intersection while some poll still held a TASK keeps it.
	r = sharedLeakReport{state: SharedLeakChecked, unreapedLatch: true}
	applyUnreapedShare(&r, 0, 0, true)
	if !r.unreapedLatch {
		t.Error("a held TASK in some poll of the agreement must keep the latch")
	}
	if !r.watchUnreaped {
		t.Error("a held TASK under the latch must keep the unreaped watch")
	}
	// No held TASK in any poll clears the watch, whatever the latch.
	r = sharedLeakReport{state: SharedLeakChecked, unreapedLatch: true, watchUnreaped: true}
	applyUnreapedShare(&r, 0, 0, false)
	if r.watchUnreaped {
		t.Error("an agreed readable result with no held TASK must clear the watch")
	}
	// An Unreadable result must NOT clear the latch: held reads 0 only
	// because the check could not run.
	r = sharedLeakReport{state: SharedLeakUnreadable, unreapedLatch: true}
	applyUnreapedShare(&r, 0, 0, false)
	if !r.unreapedLatch {
		t.Error("Unreadable must keep the standing unreaped latch")
	}
}

func TestPerBindingExitShare(t *testing.T) {
	c := sharedLeakTestCommander()
	c.profile.ExitTombstones = 8 // 8 / 2 bindings = 4 per binding
	if got := c.perBindingExitShare(); got != 4 {
		t.Errorf("share = %d, want 4", got)
	}
	c.profile.Bindings = 0
	if got := c.perBindingExitShare(); got != 0 {
		t.Errorf("no bindings: share = %d, want 0", got)
	}
}

func sharedOwnedTaskChargeRaw(cookie, scope, locator uint64) []byte {
	b := sharedTaskChargeRaw(cookie, scope)
	binary.LittleEndian.PutUint64(b[24:], locator)
	binary.LittleEndian.PutUint32(b[36:], sharedChargeOwned)
	return b
}

// TestRunLeakChecksOwnerMatch: a TASK charge is held only when it has no
// present owner in all three polls, whatever else runs in the container. Its
// owner is present when the charge is OWNED and its locator names a meta of the
// same locator, cookie and scope that is LIVE or still being born.
func TestRunLeakChecksOwnerMatch(t *testing.T) {
	const scope = 0x300
	const locator = 1<<14 | 2 // meta slot 2
	owned := sharedOwnedTaskChargeRaw(100, scope, locator)
	building := sharedTaskChargeRaw(100, scope)
	binary.LittleEndian.PutUint32(building[36:], 1) // SE_OC_BUILDING, no locator yet
	meta := func(phase uint32, loc, cookie, metaScope uint64) sharedFakeMap {
		return sharedFakeMap{2: sharedTaskMetaRaw(phase, loc, cookie, metaScope, 0, 0, 0)}
	}
	for _, tc := range []struct {
		name   string
		charge []byte
		meta   sharedFakeMap
		want   uint64
	}{
		{"live owner", owned, meta(sharedTaskMetaLive, locator, 100, scope), 0},
		{"owner pending birth", owned, meta(sharedTaskMetaPendingBirth, locator, 100, scope), 0},
		{"owner initializing", owned, meta(sharedTaskMetaInitializing, locator, 100, scope), 0},
		{"owner dead", owned, meta(2 /* SE_OL_DEAD */, locator, 100, scope), 1},
		{"meta recycled", owned, meta(sharedTaskMetaLive, 2<<14|2, 101, scope), 1},
		{"other cookie", owned, meta(sharedTaskMetaLive, locator, 101, scope), 1},
		{"other scope", owned, meta(sharedTaskMetaLive, locator, 100, scope+1), 1},
		{"building, left by a failed birth", building, meta(sharedTaskMetaPendingBirth, locator, 100, scope), 1},
		{"locator out of range", sharedOwnedTaskChargeRaw(100, scope, 1<<14|9), sharedFakeMap{}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := readableLeakCommander(scope, []uint64{100}, 10, 0)
			c.taskCharges.(sharedFakeMap)[0] = tc.charge
			c.taskMeta = tc.meta
			t0 := time.Unix(4_000_000, 0)
			c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}}
			c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
			for i := 1; i <= 3; i++ {
				c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
			}
			rep, _ := c.leakReport(0, scope)
			if rep.state != SharedLeakChecked || rep.suspected != tc.want || rep.unreaped != 0 {
				t.Fatalf("state %v suspected %d unreaped %d, want Checked %d 0", rep.state, rep.suspected, rep.unreaped, tc.want)
			}
		})
	}
	// One live owner and one charge with no owner: exactly one is held.
	c := readableLeakCommander(scope, []uint64{100, 9}, 10, 0)
	c.taskCharges.(sharedFakeMap)[0] = owned
	c.taskMeta = meta(sharedTaskMetaLive, locator, 100, scope)
	t0 := time.Unix(5_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	for i := 1; i <= 3; i++ {
		c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.suspected != 1 {
		t.Fatalf("one owned, one ownerless: state %v suspected %d, want Checked 1", rep.state, rep.suspected)
	}
}

// TestRunLeakChecksLatchKeptWhileLatestPollHolds: the unreaped latch clears
// only when every poll of the agreement saw no held TASK. A TASK first seen on
// the third poll leaves the 3-poll intersection empty but must keep the latch,
// so once the gauge falls the held TASK still reads as unreaped, not as a leak.
func TestRunLeakChecksLatchKeptWhileLatestPollHolds(t *testing.T) {
	const scope = 0x700
	c := readableLeakCommander(scope, nil, 2, 2) // share 2, gauge at share
	t0 := time.Unix(7_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	tick := func(i int) { c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second)) }
	tick(1)
	tick(2)
	c.taskCharges.(sharedFakeMap)[0] = sharedTaskChargeRaw(1, scope) // first seen on poll 3
	tick(3)
	c.exitAccounts = sharedFakeMap{0: sharedU64(0)} // the gauge falls on poll 4
	tick(4)
	tick(5)
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.unreaped != 1 || rep.suspected != 0 {
		t.Fatalf("poll 5: state %v unreaped %d suspected %d, want Checked 1 0 (latch kept, not a leak)", rep.state, rep.unreaped, rep.suspected)
	}
}

// TestRunLeakChecksUnknownGaugeIsUnreadable: a poll with held TASK charges
// whose exit gauge cannot be read cannot tell an unreaped process from a leak,
// so it is unreadable: three such polls agree Unreadable, never a leak count.
func TestRunLeakChecksUnknownGaugeIsUnreadable(t *testing.T) {
	const scope = 0x800
	c := readableLeakCommander(scope, []uint64{1, 2}, 10, 0)
	c.exitAccounts = nil // the gauge is unknown
	t0 := time.Unix(8_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	for i := 1; i <= 3; i++ {
		c.runLeakChecks(context.Background(), t0.Add(time.Duration(i)*time.Second))
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakUnreadable || rep.suspected != 0 || rep.unreaped != 0 {
		t.Fatalf("unknown gauge: state %v suspected %d unreaped %d, want Unreadable 0 0", rep.state, rep.suspected, rep.unreaped)
	}
}

// TestRunLeakChecksUnreapedOutlivesDueWindow: held TASKs counted as unreaped
// (the exit gauge at its share) keep the check due after the refusal window,
// so the count is not dropped by not-due polls while the tasks are still held.
// Once they are reaped, three readable polls with no held TASK clear the latch
// and the check returns to idle (NotDue).
func TestRunLeakChecksUnreapedOutlivesDueWindow(t *testing.T) {
	const scope = 0x900
	c := readableLeakCommander(scope, []uint64{1, 2}, 2, 2) // share 2, gauge at share
	t0 := time.Unix(9_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}} // one refusal at t0
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	now := t0
	tick := func(n int) {
		for range n {
			now = now.Add(sharedLeakPollInterval)
			c.runLeakChecks(context.Background(), now)
		}
	}
	// (a) Past the due window plus three more polls: still 2 unreaped.
	tick(int((sharedLeakDueWindow+4*sharedLeakPollInterval)/sharedLeakPollInterval) + 1)
	held := c.heldLeaks()
	if len(held) != 1 || held[0].Unreaped != 2 || held[0].Suspected != 0 {
		t.Fatalf("after the due window: heldLeaks %+v, want slot 0 with 2 unreaped and 0 suspected", held)
	}
	// (b) The tasks are reaped: charges free, gauge 0.
	c.taskCharges.(sharedFakeMap)[0] = make([]byte, sharedTaskChargeBytes)
	c.taskCharges.(sharedFakeMap)[1] = make([]byte, sharedTaskChargeBytes)
	c.exitAccounts = sharedFakeMap{0: sharedU64(0)}
	tick(3)
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.unreapedLatch || rep.unreaped != 0 {
		t.Fatalf("three readable polls with no held TASK: state %v latch %v unreaped %d, want Checked false 0", rep.state, rep.unreapedLatch, rep.unreaped)
	}
	tick(3)
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakNotDue || len(c.heldLeaks()) != 0 {
		t.Fatalf("after the latch cleared: state %v heldLeaks %+v, want NotDue and none", rep.state, c.heldLeaks())
	}
}

// TestRunLeakChecksIdleWhileGaugeStaysFull: the exit gauge can stay at its
// share after the held TASKs are reaped (its tombstones outlive them). Once
// three readable polls see no held TASK the check goes idle, and a gauge that
// stays full does not start it again: no scan in the next 60 ticks.
func TestRunLeakChecksIdleWhileGaugeStaysFull(t *testing.T) {
	const scope = 0xa00
	c := readableLeakCommander(scope, []uint64{1, 2}, 2, 2) // share 2, gauge at share
	t0 := time.Unix(10_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0}}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	now := t0
	scans := 0
	tick := func(n int) {
		for range n {
			now = now.Add(sharedLeakPollInterval)
			c.runLeakChecks(context.Background(), now)
			if p := c.leaks[0].polls; len(p) > 0 && p[len(p)-1].kind == sharedPollReadable {
				scans++
			}
		}
	}
	tick(int((sharedLeakDueWindow+4*sharedLeakPollInterval)/sharedLeakPollInterval) + 1)
	if held := c.heldLeaks(); len(held) != 1 || held[0].Unreaped != 2 {
		t.Fatalf("after the due window: heldLeaks %+v, want 2 unreaped", held)
	}
	// Reaped: both TASK charges free and TASK use 0; the gauge stays at 2/2.
	c.taskCharges.(sharedFakeMap)[0] = make([]byte, sharedTaskChargeBytes)
	c.taskCharges.(sharedFakeMap)[1] = make([]byte, sharedTaskChargeBytes)
	c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
	tick(3)
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.unreaped != 0 || rep.suspected != 0 {
		t.Fatalf("three empty readable polls: state %v unreaped %d suspected %d, want Checked 0 0", rep.state, rep.unreaped, rep.suspected)
	}
	scans = 0
	tick(60)
	if scans != 0 {
		t.Fatalf("gauge left full, nothing held, no refusal: %d of 60 ticks scanned, want 0", scans)
	}
	if rep, _ := c.leakReport(0, scope); rep.unreaped != 0 || rep.suspected != 0 || len(c.heldLeaks()) != 0 {
		t.Fatalf("idle: unreaped %d suspected %d heldLeaks %+v, want 0 0 none", rep.unreaped, rep.suspected, c.heldLeaks())
	}
	// A new own-limit refusal makes the check due again.
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 6, 0)}
	scans = 0
	tick(2)
	if scans == 0 {
		t.Fatal("a new refusal after idle: no scan, want the check due again")
	}
}

// TestRunLeakChecksStaleLatchClearedWhileIdle: the exit gauge reached its
// share while no check was due and nothing was held, then fell. A real leak
// later in the same container is a suspected leak, not unreaped processes:
// a tick with no check due and the gauge below its share clears the latch.
func TestRunLeakChecksStaleLatchClearedWhileIdle(t *testing.T) {
	const scope = 0xb00
	c := readableLeakCommander(scope, nil, 2, 2) // share 2, gauge at share, nothing held
	t0 := time.Unix(11_000_000, 0)
	c.leaks = map[uint32]*sharedLeakWatch{0: {scope: scope, taskPrev: 5, taskAt: t0.Add(-2 * sharedLeakDueWindow)}}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 5, 0)}
	now := t0
	tick := func(n int) {
		for range n {
			now = now.Add(sharedLeakPollInterval)
			c.runLeakChecks(context.Background(), now)
		}
	}
	tick(3)
	if rep, _ := c.leakReport(0, scope); !rep.unreapedLatch {
		t.Fatal("gauge at its share: latch not set")
	}
	c.exitAccounts = sharedFakeMap{0: sharedU64(0)}
	tick(1)
	if rep, _ := c.leakReport(0, scope); rep.unreapedLatch {
		t.Fatal("idle with the gauge below its share: latch kept")
	}
	// A real leak: two TASK charges held, a new own-limit refusal.
	c.taskCharges.(sharedFakeMap)[0] = sharedTaskChargeRaw(1, scope)
	c.taskCharges.(sharedFakeMap)[1] = sharedTaskChargeRaw(2, scope)
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 6, 0)}
	tick(4)
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.suspected != 2 || rep.unreaped != 0 {
		t.Fatalf("leak after a stale latch: state %v unreaped %d suspected %d, want Checked 0 2", rep.state, rep.unreaped, rep.suspected)
	}
}

func sharedExitOverflowRaw(held, faults uint64) []byte {
	b := make([]byte, sharedExitOverflowBytes)
	binary.LittleEndian.PutUint64(b[0:], held)
	binary.LittleEndian.PutUint64(b[8:], faults)
	return b
}

// TestRunLeakChecksExitedPastTombstoneShare: with the binding's tombstone
// share full, an exited child the exit could not give a tombstone keeps its
// OWNED TASK charge and LIVE owner until it is reaped. The kernel counts it
// (opaque_real_exit_overflow) and it is reported unreaped, never a leak, also
// with no refusal in the window; once it is reaped the count returns to 0 and
// the check goes idle.
func TestRunLeakChecksExitedPastTombstoneShare(t *testing.T) {
	const scope = 0xb00
	const locator = 1<<14 | 2                    // meta slot 2
	c := readableLeakCommander(scope, nil, 2, 2) // share 2, gauge at share
	c.taskCharges.(sharedFakeMap)[0] = sharedOwnedTaskChargeRaw(100, scope, locator)
	c.taskMeta = sharedFakeMap{2: sharedTaskMetaRaw(sharedTaskMetaLive, locator, 100, scope, 0, 0, 0)}
	c.exitOverflow = sharedFakeMap{0: sharedExitOverflowRaw(1, 0)}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)} // no refusal
	now := time.Unix(11_000_000, 0)
	tick := func(n int) {
		for range n {
			now = now.Add(sharedLeakPollInterval)
			c.runLeakChecks(context.Background(), now)
		}
	}
	tick(3)
	rep, _ := c.leakReport(0, scope)
	if rep.state != SharedLeakChecked || rep.unreapedTotal() != 1 || rep.suspected != 0 || !rep.unreapedLatch {
		t.Fatalf("exited child held: state %v unreaped %d suspected %d latch %v, want Checked 1 0 true", rep.state, rep.unreapedTotal(), rep.suspected, rep.unreapedLatch)
	}
	if held := c.heldLeaks(); len(held) != 1 || held[0].Unreaped != 1 || held[0].Suspected != 0 {
		t.Fatalf("heldLeaks %+v, want slot 0 with 1 unreaped", held)
	}
	// Past the due window it is still counted.
	tick(int(sharedLeakDueWindow/sharedLeakPollInterval) + 1)
	if rep, _ := c.leakReport(0, scope); rep.unreapedTotal() != 1 || !rep.unreapedLatch {
		t.Fatalf("after the due window: unreaped %d latch %v, want 1 true", rep.unreapedTotal(), rep.unreapedLatch)
	}
	// Reaped: the free cleared the count and the charge.
	c.exitOverflow = sharedFakeMap{0: sharedExitOverflowRaw(0, 0)}
	c.taskCharges.(sharedFakeMap)[0] = make([]byte, sharedTaskChargeBytes)
	c.exitAccounts = sharedFakeMap{0: sharedU64(0)}
	tick(1)
	if rep, _ := c.leakReport(0, scope); rep.unreapedTotal() != 0 {
		t.Fatalf("after the reap: unreaped %d, want 0", rep.unreapedTotal())
	}
	tick(6)
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakNotDue || len(c.heldLeaks()) != 0 {
		t.Fatalf("after the reap: state %v heldLeaks %+v, want NotDue and none", rep.state, c.heldLeaks())
	}
}

// TestRunLeakChecksExitedPastShareUnknown: a count that cannot be read, or a
// mark the exit could not set during this scope (faults above the scope's
// first read), is unknown: the check reports Unreadable and never a 0 count
// or a count that leaves the child out. A fault from before this scope does
// not count.
func TestRunLeakChecksExitedPastShareUnknown(t *testing.T) {
	const scope = 0xc00
	for _, tc := range []struct {
		name  string
		first []byte // the first read of this scope
		later sharedBytesMap
	}{
		{"no map", nil, nil},
		{"short value", sharedExitOverflowRaw(0, 0), sharedFakeMap{0: make([]byte, 8)}},
		{"read error", sharedExitOverflowRaw(0, 0), sharedFakeMap{}},
		{"mark fault in this scope", sharedExitOverflowRaw(1, 3), sharedFakeMap{0: sharedExitOverflowRaw(1, 4)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := readableLeakCommander(scope, nil, 2, 0)
			c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)}
			c.exitOverflow = nil
			if tc.first != nil {
				c.exitOverflow = sharedFakeMap{0: tc.first}
			}
			now := time.Unix(12_000_000, 0)
			now = now.Add(sharedLeakPollInterval)
			c.runLeakChecks(context.Background(), now)
			c.exitOverflow = tc.later
			for range 3 {
				now = now.Add(sharedLeakPollInterval)
				c.runLeakChecks(context.Background(), now)
			}
			rep, _ := c.leakReport(0, scope)
			if rep.state != SharedLeakUnreadable || rep.exitedKnown || rep.unreapedTotal() != 0 {
				t.Fatalf("state %v known %v unreaped %d, want Unreadable false 0", rep.state, rep.exitedKnown, rep.unreapedTotal())
			}
			if held := c.heldLeaks(); len(held) != 1 || held[0].State != SharedLeakUnreadable {
				t.Fatalf("heldLeaks %+v, want slot 0 Unreadable", held)
			}
		})
	}
	// Faults already counted before this scope's first read are not this
	// scope's: the count stays known.
	c := readableLeakCommander(scope, nil, 2, 0)
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)}
	c.exitOverflow = sharedFakeMap{0: sharedExitOverflowRaw(0, 7)}
	now := time.Unix(13_000_000, 0)
	for range 4 {
		now = now.Add(sharedLeakPollInterval)
		c.runLeakChecks(context.Background(), now)
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakNotDue || !rep.exitedKnown {
		t.Fatalf("earlier faults: state %v known %v, want NotDue true", rep.state, rep.exitedKnown)
	}
}

// TestRunLeakChecksExitedPastShareTransientRead: one failed read of the gauge
// after three good polls keeps the last count with the last agreed state
// (Checked, 1 unreaped, still in the held leak list), as one failed read of
// any other input does; only once three polls agree Unreadable is the count
// left out, and the next good read brings it back.
func TestRunLeakChecksExitedPastShareTransientRead(t *testing.T) {
	const scope = 0xd00
	const locator = 1<<14 | 2
	c := readableLeakCommander(scope, nil, 2, 2)
	c.taskCharges.(sharedFakeMap)[0] = sharedOwnedTaskChargeRaw(100, scope, locator)
	c.taskMeta = sharedFakeMap{2: sharedTaskMetaRaw(sharedTaskMetaLive, locator, 100, scope, 0, 0, 0)}
	good := sharedFakeMap{0: sharedExitOverflowRaw(1, 0)}
	c.exitOverflow = good
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)}
	now := time.Unix(14_000_000, 0)
	tick := func() sharedLeakReport {
		now = now.Add(sharedLeakPollInterval)
		c.runLeakChecks(context.Background(), now)
		rep, _ := c.leakReport(0, scope)
		return rep
	}
	for range 3 {
		tick()
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.unreapedTotal() != 1 {
		t.Fatalf("three good polls: state %v unreaped %d, want Checked 1", rep.state, rep.unreapedTotal())
	}
	c.exitOverflow = sharedFakeMap{} // a lookup error
	rep := tick()
	if rep.state != SharedLeakChecked || rep.unreapedTotal() != 1 {
		t.Fatalf("one failed read: state %v unreaped %d, want Checked 1 (the last agreed report)", rep.state, rep.unreapedTotal())
	}
	if held := c.heldLeaks(); len(held) != 1 || held[0].Unreaped != 1 {
		t.Fatalf("one failed read: heldLeaks %+v, want slot 0 with 1 unreaped", held)
	}
	tick()
	if rep = tick(); rep.state != SharedLeakUnreadable || rep.unreapedTotal() != 0 {
		t.Fatalf("three failed reads: state %v unreaped %d, want Unreadable 0", rep.state, rep.unreapedTotal())
	}
	c.exitOverflow = good
	if rep = tick(); rep.unreapedTotal() != 1 {
		t.Fatalf("a good read again: unreaped %d, want 1", rep.unreapedTotal())
	}
}

// TestRunLeakChecksExitedPastShareFaultedAccount: a faulted account skips the
// charge scan (the fault shows as reaper quarantine), but an unknown exit
// overflow count still counts as an unreadable poll, so a kept count does not
// outlive three failed reads. One failed read keeps the last count; a faulted
// account with good overflow reads stays NotDue as before.
func TestRunLeakChecksExitedPastShareFaultedAccount(t *testing.T) {
	const scope = 0xe00
	const locator = 1<<14 | 2
	setup := func() (*productCommander, func() sharedLeakReport) {
		c := readableLeakCommander(scope, nil, 2, 2)
		c.taskCharges.(sharedFakeMap)[0] = sharedOwnedTaskChargeRaw(100, scope, locator)
		c.taskMeta = sharedFakeMap{2: sharedTaskMetaRaw(sharedTaskMetaLive, locator, 100, scope, 0, 0, 0)}
		c.exitOverflow = sharedFakeMap{0: sharedExitOverflowRaw(1, 0)}
		c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)}
		now := time.Unix(15_000_000, 0)
		tick := func() sharedLeakReport {
			now = now.Add(sharedLeakPollInterval)
			c.runLeakChecks(context.Background(), now)
			rep, _ := c.leakReport(0, scope)
			return rep
		}
		for range 3 {
			tick()
		}
		if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakChecked || rep.unreapedTotal() != 1 {
			t.Fatalf("three good polls: state %v unreaped %d, want Checked 1", rep.state, rep.unreapedTotal())
		}
		// Reaped, and the WORK account faults.
		c.taskCharges.(sharedFakeMap)[0] = make([]byte, sharedTaskChargeBytes)
		c.taskAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 0, 0, scope)}
		c.workAccounts = sharedFakeMap{0: sharedOpaqueAccountBytes(40, 0, 1, 0, scope)}
		return c, tick
	}
	c, tick := setup()
	c.exitOverflow = sharedFakeMap{} // lookups fail
	if rep := tick(); rep.unreapedTotal() != 1 || rep.state != SharedLeakChecked {
		t.Fatalf("one failed read: state %v unreaped %d, want Checked 1", rep.state, rep.unreapedTotal())
	}
	tick()
	if rep := tick(); rep.state != SharedLeakUnreadable || rep.unreapedTotal() != 0 {
		t.Fatalf("three failed reads with a faulted account: state %v unreaped %d, want Unreadable 0", rep.state, rep.unreapedTotal())
	}
	if held := c.heldLeaks(); len(held) != 1 || held[0].Unreaped != 0 || held[0].State != SharedLeakUnreadable {
		t.Fatalf("heldLeaks %+v, want slot 0 Unreadable with no unreaped count", held)
	}

	// Good overflow reads (reaped: 0) with the faulted account: NotDue, as before.
	c, tick = setup()
	c.exitOverflow = sharedFakeMap{0: sharedExitOverflowRaw(0, 0)}
	for range 4 {
		tick()
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakNotDue || rep.unreapedTotal() != 0 {
		t.Fatalf("faulted account, good reads: state %v unreaped %d, want NotDue 0", rep.state, rep.unreapedTotal())
	}
}

// TestRunLeakChecksExitedPastShareNoClassChange: an image without the
// class-change maps skips the charge scan, but with the overflow map loaded
// its count is still read and published. One failed read keeps the count;
// three agree Unreadable and leave it out. Without the overflow map the polls
// stay NotDue and nothing is listed.
func TestRunLeakChecksExitedPastShareNoClassChange(t *testing.T) {
	const scope = 0xf00
	c := readableLeakCommander(scope, nil, 2, 0)
	c.classChange = false
	c.exitOverflow = sharedFakeMap{0: sharedExitOverflowRaw(1, 0)}
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)}
	now := time.Unix(16_000_000, 0)
	tick := func() sharedLeakReport {
		now = now.Add(sharedLeakPollInterval)
		c.runLeakChecks(context.Background(), now)
		rep, _ := c.leakReport(0, scope)
		return rep
	}
	for range 3 {
		tick()
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakNotDue || rep.unreapedTotal() != 1 {
		t.Fatalf("three good reads: state %v unreaped %d, want NotDue 1", rep.state, rep.unreapedTotal())
	}
	c.exitOverflow = sharedFakeMap{} // lookups fail
	if rep := tick(); rep.state != SharedLeakNotDue || rep.unreapedTotal() != 1 {
		t.Fatalf("one failed read: state %v unreaped %d, want NotDue 1", rep.state, rep.unreapedTotal())
	}
	tick()
	if rep := tick(); rep.state != SharedLeakUnreadable || rep.unreapedTotal() != 0 {
		t.Fatalf("three failed reads: state %v unreaped %d, want Unreadable 0", rep.state, rep.unreapedTotal())
	}
	if held := c.heldLeaks(); len(held) != 1 || held[0].Unreaped != 0 || held[0].State != SharedLeakUnreadable {
		t.Fatalf("heldLeaks %+v, want slot 0 Unreadable with no unreaped count", held)
	}

	// No overflow map: NotDue as before, nothing listed.
	c = readableLeakCommander(scope, nil, 2, 0)
	c.classChange = false
	c.exitOverflow = nil
	c.roots = sharedFakeMap{0: sharedRootBytes(scope, 0, 0)}
	for range 6 {
		tick()
	}
	if rep, _ := c.leakReport(0, scope); rep.state != SharedLeakNotDue || rep.unreapedTotal() != 0 || len(c.heldLeaks()) != 0 {
		t.Fatalf("no overflow map: state %v unreaped %d heldLeaks %+v, want NotDue 0 none", rep.state, rep.unreapedTotal(), c.heldLeaks())
	}
}
