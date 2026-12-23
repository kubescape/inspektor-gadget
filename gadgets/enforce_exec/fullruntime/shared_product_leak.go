// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"errors"
	"sort"
	"time"
)

// SharedLeakState is the outcome of the publisher's periodic account leak check
// of one binding, reported in SharedBindingStatus and turned by the
// node-agent status into the ExecSlotLeak reason.
type SharedLeakState uint8

const (
	// SharedLeakNotDue: no leak check was due. Either no refusal landed within
	// sharedLeakDueWindow, nothing is still suspected and no held TASK is
	// counted as unreaped (the unreaped latch is clear), or the account
	// faulted (that fault already shows as reaper quarantine / NotReady, so the
	// leak check is skipped).
	SharedLeakNotDue SharedLeakState = iota
	// SharedLeakChecked: three readable polls in a row agreed. SuspectedLeaks is
	// the count of TASK and WORK charges present and unowned in all three (0
	// means a due check found no leak).
	SharedLeakChecked
	// SharedLeakUnreadable: three due polls in a row could not read an account,
	// the charges or a charge owner's meta. Reported as
	// ExecSlotLeak "could not be checked", never a silent zero. One failed read
	// among readable polls does not reach this: it restarts the agreement.
	SharedLeakUnreadable
)

const (
	// sharedRefusalWindow is how long after a RefusedTask/RefusedWork move the
	// binding counts as at its own-limit (the ExecTaskLimit/ExecWorkLimit
	// reasons).
	sharedRefusalWindow = 60 * time.Second
	// sharedLeakDueWindow is how long after the last refusal a leak check stays
	// due, so a short refusal burst still yields sharedRefusalPolls polls.
	sharedLeakDueWindow = 5 * time.Minute
	// sharedLeakPollInterval is the leak sub-ticker period (sharedRefusalPolls
	// of these confirm a leak).
	sharedLeakPollInterval = 5 * time.Second
	// sharedRefusalPolls is the number of same-kind polls in a row an agreed
	// leak reading needs, so one fork/exit race or one failed read is not
	// reported.
	sharedRefusalPolls   = 3
	sharedRouteFreePhase = 0 // SE_ROUTE_FREE: the slot is recycled
	sharedRouteWithdrawn = 3 // SE_ROUTE_WITHDRAWN: the range is still held
	sharedChargeFree     = 0 // SE_OC_FREE / SE_OWK_FREE
	sharedChargeOwned    = 2 // SE_OC_OWNED: a TASK charge with its owner published
	sharedWorkFaultHeld  = 4 // SE_OWK_FAULT_HELD: a faulted WORK account
	sharedTaskMetaLive   = 1 // SE_OL_LIVE: the owning task is live
	// SE_OL_INITIALIZING and SE_OL_PENDING_BIRTH: the owning task is being born.
	sharedTaskMetaInitializing = 3
	sharedTaskMetaPendingBirth = 4
	// SE_OL_SLOT_BITS: a locator is a generation over the meta slot.
	sharedLocatorSlotBits = 14
	sharedLocatorSlotMask = 1<<sharedLocatorSlotBits - 1
)

// sharedRefusalActive reports whether a QUOTA refusal counter is active: it
// moved forward within sharedRefusalWindow ending at now. For the first sample
// of a scope the caller passes prev=0 and prevAt=zero, so a counter already
// above 0 before the first poll reads as a fresh move (the kernel resets the
// counter to 0 for each container). moved is the new prevAt to store.
func sharedRefusalActive(prev, cur uint64, prevAt, now time.Time) (active bool, moved time.Time) {
	if cur != prev {
		return true, now
	}
	if prevAt.IsZero() {
		return false, prevAt
	}
	return now.Sub(prevAt) < sharedRefusalWindow, prevAt
}

// sharedLeakDue reports whether a leak check is due for a binding: a refusal
// landed within sharedLeakDueWindow, a leak is still suspected, the last
// agreed report could not be read (so a persistent unreadable check keeps
// reporting), or held TASKs counted as unreaped are being watched
// (watchUnreaped: they keep being checked until they are reaped). It ends only
// when none of the four holds. The watch, not the latch or the unreaped count,
// keeps it due: the latch is set again on every tick the exit gauge is at its
// share, also after its holders were reaped, and the count drops to 0 as soon
// as the polls share no held cookie. The watch is set only by an agreed
// readable result that saw a held TASK under the latch, and cleared by one
// that saw none.
func sharedLeakDue(lastRefusalAt, now time.Time, suspected uint64, state SharedLeakState, watchUnreaped bool) bool {
	return (!lastRefusalAt.IsZero() && now.Sub(lastRefusalAt) < sharedLeakDueWindow) ||
		suspected > 0 || state == SharedLeakUnreadable || watchUnreaped
}

// sharedLeakKind is one poll's outcome before the sharedRefusalPolls agreement.
type sharedLeakKind uint8

const (
	sharedPollNotDue     sharedLeakKind = iota // no check was due (or the account faulted)
	sharedPollReadable                         // a due check read every input
	sharedPollUnreadable                       // a due check could not read some input
)

// sharedLeakPoll is one poll's identities. For a readable poll, taskCookies are
// the occupied TASK charge cookies of the binding scope with no present owner
// (taskOwnerPresent), and unnamedWork the WORK charge cookies occupied but not
// named by their owner. A leak counts an identity only when it is present in
// every poll of the agreement, so a cookie that differs each poll (fork/exit
// turnover, a charge finishing) never counts.
type sharedLeakPoll struct {
	kind        sharedLeakKind
	taskCookies map[uint64]struct{}
	unnamedWork map[uint64]struct{}
}

// sharedLeakAgree folds the last sharedRefusalPolls polls into an agreed state
// and the suspected TASK and WORK leak counts. The polls must be the same kind
// in a row: three readable give SharedLeakChecked with the intersection of
// their identity sets, three unreadable give SharedLeakUnreadable, three not-due
// give SharedLeakNotDue. Any mix (a failed read among readable polls, a poll
// that became not-due) does not agree: ok is false and the last agreed report
// stands. heldTask and workLeak are meaningful only for SharedLeakChecked;
// anyHeld is true when any poll of the agreement saw a held TASK (the union,
// not the intersection, is non-empty).
func sharedLeakAgree(polls []sharedLeakPoll) (state SharedLeakState, heldTask, workLeak uint64, anyHeld, ok bool) {
	if len(polls) < sharedRefusalPolls {
		return SharedLeakNotDue, 0, 0, false, false
	}
	last := polls[len(polls)-sharedRefusalPolls:]
	for _, p := range last[1:] {
		if p.kind != last[0].kind {
			return SharedLeakNotDue, 0, 0, false, false
		}
	}
	switch last[0].kind {
	case sharedPollNotDue:
		return SharedLeakNotDue, 0, 0, false, true
	case sharedPollUnreadable:
		return SharedLeakUnreadable, 0, 0, false, true
	}
	// Readable: intersect the identity sets.
	taskCookies := last[0].taskCookies
	work := last[0].unnamedWork
	for _, p := range last {
		anyHeld = anyHeld || len(p.taskCookies) > 0
	}
	for _, p := range last[1:] {
		taskCookies = sharedIntersectU64(taskCookies, p.taskCookies)
		work = sharedIntersectU64(work, p.unnamedWork)
	}
	return SharedLeakChecked, uint64(len(taskCookies)), uint64(len(work)), anyHeld, true
}

func sharedIntersectU64(a, b map[uint64]struct{}) map[uint64]struct{} {
	out := map[uint64]struct{}{}
	for k := range a {
		if _, ok := b[k]; ok {
			out[k] = struct{}{}
		}
	}
	return out
}

// runLeakChecks sweeps the active and withdrawn bindings once, on the leak
// sub-ticker (sharedLeakPollInterval). It is the only writer of c.leaks and
// holds c.leakMu only to read and store a watch, never across the map reads.
func (c *productCommander) runLeakChecks(ctx context.Context, now time.Time) {
	for slot := uint32(0); uint64(slot) < c.profile.Bindings; slot++ {
		route, err := c.route(slot)
		if err != nil {
			if errors.Is(err, ErrSharedRouteFree) {
				c.dropLeakWatch(slot) // FREE/recycled: the range is released
			}
			continue // any other read error keeps the watch; never deletes it
		}
		switch {
		case route.Scope == 0:
			c.dropLeakWatch(slot) // no scope: nothing to hold
		case route.Phase == sharedRouteActive:
			c.observeBindingLeak(ctx, slot, route, now)
		case route.Phase == sharedRouteWithdrawn:
			c.holdWithdrawnLeak(slot, route)
		}
	}
}

func (c *productCommander) dropLeakWatch(slot uint32) {
	c.leakMu.Lock()
	delete(c.leaks, slot)
	c.leakMu.Unlock()
}

// holdWithdrawnLeak keeps the agreed report of a withdrawn route whose range is
// still held (a TASK or WORK account still has used > 0), without a census or
// walk (the census needs an ACTIVE route). When both accounts are empty the
// range is released: the suspicion clears.
func (c *productCommander) holdWithdrawnLeak(slot uint32, route SharedRouteState) {
	c.leakMu.Lock()
	w := c.leaks[slot]
	c.leakMu.Unlock()
	if w == nil || w.scope != route.Scope {
		return
	}
	taskUsed, _, taskKnown := c.taskAccount(slot, route.Scope)
	workUsed, _, workKnown := c.workAccount(slot, route.Scope)
	if (taskKnown && taskUsed == 0) && (workKnown && workUsed == 0) {
		c.dropLeakWatch(slot)
		return
	}
	c.leakMu.Lock()
	if w := c.leaks[slot]; w != nil && w.scope == route.Scope {
		w.withdrawn = true // held range: expose at node level, not through a published route
	}
	c.leakMu.Unlock()
}

// SharedHeldLeak is one binding whose range is still reserved by a suspected or
// unverifiable leak, for the node-level Degraded text. A withdrawn route that is
// only draining (nothing suspected, readable) does not appear. Suspected and
// Unreaped are kept apart: unreaped processes are an ExecTaskLimit (processes the
// reaper has not yet collected), never named a leak in the node text.
type SharedHeldLeak struct {
	Slot      uint32
	Scope     uint64
	Suspected uint64
	Unreaped  uint64
	State     SharedLeakState
	Withdrawn bool
}

// heldLeaks lists every watch with a suspected or unreaped count, or an
// unreadable check, across ACTIVE and WITHDRAWN routes, sorted by slot so the
// node status text is stable from poll to poll.
func (c *productCommander) heldLeaks() []SharedHeldLeak {
	c.leakMu.Lock()
	defer c.leakMu.Unlock()
	var out []SharedHeldLeak
	for slot, w := range c.leaks {
		r := w.report
		if r.suspected == 0 && r.unreaped == 0 && r.exitedHeld == 0 && r.state != SharedLeakUnreadable {
			continue
		}
		out = append(out, SharedHeldLeak{
			Slot: slot, Scope: w.scope, Suspected: r.suspected, Unreaped: r.unreapedTotal(),
			State: r.state, Withdrawn: w.withdrawn,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// observeBindingLeak updates slot's watch for one tick of an ACTIVE route: the
// refusal window (immediate) and, when a leak check is due, one poll folded into
// the sharedRefusalPolls agreement. A new scope on the slot resets the watch so
// the first sample's refusal baseline is 0.
func (c *productCommander) observeBindingLeak(ctx context.Context, slot uint32, route SharedRouteState, now time.Time) {
	c.leakMu.Lock()
	w := c.leaks[slot]
	if w == nil || w.scope != route.Scope {
		w = &sharedLeakWatch{scope: route.Scope}
	}
	prev := *w
	c.leakMu.Unlock()

	counts, refusalsKnown := c.bindingCounts(slot, route.Scope)
	// The route was read before the counter: a same-scope revision can commit
	// between the two. A moved TASK counter is attributed only to a route that
	// still reads the same after it. Otherwise this tick defers the TASK move
	// (taskPrev and taskAt are kept, so the next tick sees it) and judges the
	// TASK window by its last accepted move; the WORK and stall counts, read
	// for this scope, are processed as usual.
	deferTask := false
	if refusalsKnown && counts.RefusedTask != prev.taskPrev {
		again, err := c.route(slot)
		deferTask = err != nil || !sameRouteRevision(again, route)
	}
	task, work := counts.RefusedTask, counts.RefusedWork
	if deferTask {
		task = prev.taskPrev
	}
	taskPrev, taskAt := prev.taskPrev, prev.taskAt
	workPrev, workAt := prev.workPrev, prev.workAt
	stallPrev, stallAt := prev.stallPrev, prev.stallAt
	var rTaskActive, rWorkActive, stalledActive bool
	if refusalsKnown {
		rTaskActive, taskAt = sharedRefusalActive(prev.taskPrev, task, prev.taskAt, now)
		rWorkActive, workAt = sharedRefusalActive(prev.workPrev, work, prev.workAt, now)
		taskPrev, workPrev = task, work
		stalled := counts.StalledTask + counts.StalledWork
		stalledActive, stallAt = sharedRefusalActive(prev.stallPrev, stalled, prev.stallAt, now)
		stallPrev = stalled
	}

	// The check is due for sharedLeakDueWindow after the count last MOVED, which
	// is the later of taskAt/workAt. Taking now on every active tick would keep
	// it due for the window plus the whole refusal window.
	lastRefusalAt := taskAt
	if workAt.After(lastRefusalAt) {
		lastRefusalAt = workAt
	}
	// Exited children that keep their TASK charge (no tombstone): unknown when
	// the gauge cannot be read or a mark could not be set during this scope.
	exitFaultBase, exitFaultSet := prev.exitFaultBase, prev.exitFaultSet
	exitedHeld, exitFaults, exitedKnown := c.exitOverflowAccount(slot)
	if exitedKnown && !exitFaultSet {
		exitFaultBase, exitFaultSet = exitFaults, true
	}
	exitedKnown = exitedKnown && exitFaults == exitFaultBase
	if !exitedKnown {
		// Keep the last count with the last agreed report, as one failed read
		// of any other input does; it is left out once the check agrees
		// Unreadable (below), never read as 0 before that.
		exitedHeld = prev.report.exitedHeld
	}
	// Due also while such children are held, or their count is unknown, so
	// the count is kept current and an unknown one reads as an unreadable
	// check, never as 0.
	due := sharedLeakDue(lastRefusalAt, now, prev.report.suspected, prev.report.state, prev.report.watchUnreaped) ||
		exitedHeld > 0 || !exitedKnown
	poll := c.pollBindingLeak(slot, route, due)
	gauge, gaugeKnown := c.exitAccount(slot)
	if poll.kind == sharedPollReadable && len(poll.taskCookies) > 0 && !gaugeKnown {
		// Without the exit gauge a held TASK cannot be told from an unreaped
		// process: the poll is unreadable, never a confident leak.
		poll = sharedLeakPoll{kind: sharedPollUnreadable}
	}
	if !exitedKnown && (c.exitOverflow != nil || poll.kind == sharedPollReadable) {
		// An unknown exit overflow count is an unreadable poll, also when the
		// charge scan was skipped (a faulted account or no class-change maps)
		// while the overflow map is loaded, so a kept count never outlives
		// three failed reads. Without that map no count is ever kept: only a
		// readable scan is turned unreadable, as before.
		poll = sharedLeakPoll{kind: sharedPollUnreadable}
	}

	polls := append(prev.polls, poll)
	if len(polls) > sharedRefusalPolls {
		polls = polls[len(polls)-sharedRefusalPolls:]
	}

	report := prev.report
	// The hold is armed only by a TASK refusal counted since the last read
	// (the counter moved), so a refusal of an earlier class of this scope never
	// arms it; it clears only once the counter reads with its window run out.
	// A deferred TASK move neither sets nor clears the hold this tick.
	c.holdOverLimit(ctx, slot, route, refusalsKnown && task != prev.taskPrev, refusalsKnown && !deferTask && !rTaskActive, &report)
	report.refusedTaskActive, report.refusedWorkActive = rTaskActive || report.overLimitHeld, rWorkActive
	report.stalledActive = stalledActive
	report.exitedHeld, report.exitedKnown = exitedHeld, exitedKnown
	taskUsed, _, _ := c.taskAccount(slot, route.Scope)
	workUsed, _, _ := c.workAccount(slot, route.Scope)
	report.taskUsed, report.workUsed = uint64(taskUsed), uint64(workUsed)
	// Read the exit gauge every tick of this ACTIVE route and latch when it is at
	// its share, so a child reaped between a full share and the 3-poll agreement
	// does not make the held unreaped processes read as a leak (applyUnreapedShare clears the
	// latch only when no poll of an agreed readable result saw a held TASK).
	// A tick with no check due and the gauge below its share also clears it:
	// no agreement is in progress, so a latch left from an earlier full share
	// cannot turn a later real leak into unreaped processes.
	if gaugeKnown {
		if share := c.perBindingExitShare(); share > 0 && gauge >= share {
			report.unreapedLatch = true
		} else if !due {
			report.unreapedLatch = false
		}
	}
	if state, heldTask, workLeak, anyHeld, ok := sharedLeakAgree(polls); ok {
		report.state = state
		// Exited children still held keep the latch: their reap is not done.
		applyUnreapedShare(&report, heldTask, workLeak, anyHeld || exitedHeld > 0)
	}
	if !exitedKnown && report.state == SharedLeakUnreadable {
		report.exitedHeld = 0 // the unknown count shows as the Unreadable check
	}

	c.leakMu.Lock()
	if c.leaks == nil {
		c.leaks = map[uint32]*sharedLeakWatch{}
	}
	c.leaks[slot] = &sharedLeakWatch{
		scope: route.Scope, taskPrev: taskPrev, workPrev: workPrev,
		taskAt: taskAt, workAt: workAt,
		stallPrev: stallPrev, stallAt: stallAt,
		polls: polls, report: report,
		exitFaultBase: exitFaultBase, exitFaultSet: exitFaultSet,
	}
	c.leakMu.Unlock()
}

// sameRouteRevision reports whether a and b are the same binding at the same
// revision: identity (cgroup, scope, incarnation), generation and class.
func sameRouteRevision(a, b SharedRouteState) bool {
	return a.Cgroup == b.Cgroup && a.Scope == b.Scope && a.Incarnation == b.Incarnation &&
		a.Generation == b.Generation && a.Class == b.Class
}

// sharedOverLimitCensusTimeout bounds one census run of the over-limit hold.
const sharedOverLimitCensusTimeout = 2 * time.Second

// holdOverLimit keeps an Audit route at its TASK own-limit (refusedTaskActive)
// past the refusal window while processes that run unchecked are still in
// its cgroup. Under Audit a fork over the limit runs with no TASK, and so do
// its descendants; the class-change census counts them Untracked (a key left
// at a reused task address counts Unreadable). The census cannot tell them
// from a runtime exec entry and what it forks, which also run unchecked under
// Audit, so the hold covers both. refused is a TASK refusal observed while the
// route is Audit (the refusal counter moved since its last read, with the
// route read at the same revision before and after the counter): it sets the
// hold. A refusal already observed under Strict, whose fork was denied, never
// sets it after a switch to Audit; a Strict refusal counted between two polls
// can be first observed after the switch, and then it sets it. expired is the TASK refusal window known to have run out (the
// counter was read this tick). While held, every tick runs the census (only
// held bindings pay for it); a readable census of 0 with expired clears the
// hold, and with it the latch, so a later runtime exec alone never sets it
// again. An unreadable census, an image without one, or a refusal counter
// that cannot be read keeps the hold: unknown never clears it. A route of another class drops it (Strict refuses
// such forks, and an Audit to Strict switch needs a census of 0).
func (c *productCommander) holdOverLimit(ctx context.Context, slot uint32, route SharedRouteState, refused, expired bool, report *sharedLeakReport) {
	if route.Class != sharedClassAudit {
		report.overLimitHeld, report.overLimitRunning, report.overLimitKnown = false, 0, false
		return
	}
	if refused {
		report.overLimitHeld = true
	}
	if !report.overLimitHeld {
		report.overLimitRunning, report.overLimitKnown = 0, false
		return
	}
	run := c.census
	if c.overLimitCensus != nil {
		run = c.overLimitCensus
	}
	cctx, cancel := context.WithTimeout(ctx, sharedOverLimitCensusTimeout)
	census, err := run(cctx, slot, route.Cgroup)
	cancel()
	if err != nil {
		report.overLimitKnown = false
		return
	}
	report.overLimitRunning = uint64(census.Untracked) + uint64(census.Unreadable)
	report.overLimitKnown = true
	if report.overLimitRunning == 0 && expired {
		report.overLimitHeld, report.overLimitKnown = false, false
	}
}

// pollBindingLeak takes one leak poll for an ACTIVE route. Not due or a faulted
// account give sharedPollNotDue (the fault shows elsewhere). Otherwise every
// input must read: any failure gives sharedPollUnreadable, never a false
// readable poll with fewer identities.
func (c *productCommander) pollBindingLeak(slot uint32, route SharedRouteState, due bool) sharedLeakPoll {
	if !due {
		return sharedLeakPoll{kind: sharedPollNotDue}
	}
	if !c.classChange {
		// An image without the class-change maps: skip the leak part. The limit reasons
		// (RefusedTaskActive/RefusedWorkActive) still report from observeBindingLeak.
		return sharedLeakPoll{kind: sharedPollNotDue}
	}
	_, taskFault, taskKnown := c.taskAccount(slot, route.Scope)
	_, workFault, workKnown := c.workAccount(slot, route.Scope)
	if (taskKnown && taskFault != 0) || (workKnown && workFault != 0) {
		return sharedLeakPoll{kind: sharedPollNotDue} // faulted: shows as reaper quarantine
	}
	if !taskKnown || !workKnown {
		// An unreadable account cannot be ruled faulted: do not report a leak
		// off the charges alone.
		return sharedLeakPoll{kind: sharedPollUnreadable}
	}

	taskCookies, taskOK := c.pollTaskCharges(slot, route.Scope)
	unnamedWork, workFaulted, workOK := c.pollUnnamedWork(slot, route.Scope)
	if workFaulted {
		return sharedLeakPoll{kind: sharedPollNotDue}
	}
	if !taskOK || !workOK {
		return sharedLeakPoll{kind: sharedPollUnreadable}
	}
	return sharedLeakPoll{kind: sharedPollReadable, taskCookies: taskCookies, unnamedWork: unnamedWork}
}

// applyUnreapedShare splits the agreed leak into SuspectedLeaks (ExecSlotLeak) and
// Unreaped (ExecTaskLimit). The exited-but-unreaped TASK gauge
// (opaque_real_exit_accounts) counts exited tasks holding no TASK credit, so it
// is never subtracted and never a leak. Only once it reaches its per-binding
// share do further exits keep their TASK slot: then held TASKs are unreaped
// processes (Unreaped = held, the TASK limit), not a leak, and SuspectedLeaks is
// WORK only. The share-full state is latched until held returns to 0, because
// the gauge drops the moment one child is reaped.
// perBindingExitShare is the per-binding share of the exited-but-unreaped TASK
// tombstones: at or above it, the binding's held TASK charges are exited tasks the
// reaper has not yet collected, not a leak.
func (c *productCommander) perBindingExitShare() uint64 {
	if c.profile.Bindings == 0 {
		return 0
	}
	return c.profile.exitTombstones() / c.profile.Bindings
}

// applyUnreapedShare splits an agreed readable result into unreaped processes and
// suspected leaks using the latch set per tick (observeBindingLeak reads the
// gauge). Here the latch clears only on an agreed readable result in which no
// poll saw a held TASK (anyHeld false), so a TASK first seen on the latest poll
// or an Unreadable never drops a standing unreaped classification; the other
// clear is a not-due tick with the gauge below its share (observeBindingLeak).
func applyUnreapedShare(report *sharedLeakReport, heldTask, workLeak uint64, anyHeld bool) {
	if report.state == SharedLeakChecked && heldTask > 0 && report.unreapedLatch {
		report.unreaped = heldTask
		report.suspected = workLeak
	} else {
		report.unreaped = 0
		report.suspected = heldTask + workLeak
	}
	if report.state == SharedLeakChecked {
		report.watchUnreaped = anyHeld && report.unreapedLatch
		if !anyHeld {
			report.unreapedLatch = false
		}
	}
}

// unreapedTotal is the report's exited, not yet reaped children that hold a
// TASK charge: the held charges counted unreaped and the exits that could not
// record a tombstone (SharedBindingStatus.Unreaped).
func (r sharedLeakReport) unreapedTotal() uint64 { return r.unreaped + r.exitedHeld }

// leakReport returns slot's agreed leak report when its watch is this scope.
func (c *productCommander) leakReport(slot uint32, scope uint64) (sharedLeakReport, bool) {
	c.leakMu.Lock()
	defer c.leakMu.Unlock()
	if w := c.leaks[slot]; w != nil && w.scope == scope {
		return w.report, true
	}
	return sharedLeakReport{}, false
}
