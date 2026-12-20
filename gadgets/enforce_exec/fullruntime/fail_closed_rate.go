// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"fmt"
	"math"
	"time"
)

// FailClosedRateClasses mirrors the opaque_real_fail_closed_rates witness
// (ENFORCE_EXEC_POOL_OPAQUE_FAIL_CLOSED_RATE_CANDIDATE in
// bpf/opaque_real_owner_child_candidate.bpf.c), indexed by class: TASK
// quota LIMIT, source refusal, missing target, evaluation WORK refusal,
// deferred storage quarantine, other constructor failure, and (G019 M0)
// first-exec qualification fault, pending-receipt quarantine, birth target
// parent open failure, and the interpreter continuation refusals (GAP).
//
// The G019 M0 classes cover the outcomes G025 excluded:
//   - qualification: an owned exec refused because real_owner_birth_qualify
//     faulted at bprm_check (first-exec qualification is now built with the
//     verdict candidate, not only under the successful-birth diagnostic);
//     the same fault at task_alloc was and stays a source refusal;
//   - pending: an owned exec refused while a prior terminal receipt is
//     pending (real_owner_reader_begin_core result & 8), quarantined by
//     real_owner_reader_quarantine_pending;
//   - open-parent: real_owner_child_open_parent failed in
//     real_owner_child_finish;
//   - gap [9]: interpreter continuation refusals only (G019 gap 4, H1;
//     real_owner_continue_refuse, reason in opaque_real_interp_stats).
//     Migration relabel (gap 5) is a binding status, never counted. The
//     G019 gaps 1-3 refusals are not counted here: they land in
//     CONSTRUCT [5], QUALIFY [6] and OPEN_PARENT [8].
//
// Remaining exclusions of an object without the product publisher
// (FailClosedRateLegacyCounters cells): an exec of a task that has no TASK
// (born before the binding, or a birth already counted as refused or
// unconstructed) fails real_owner_child_open_parent in the exec reader and
// is not counted again, and a pending-receipt quarantine on the fork path is
// part of the source refusal class. A zero rate is therefore evidence for
// managed, TASK-carrying births and execs only.
//
// A product-publisher object (FailClosedRateCounters cells) closes the first
// exclusion: that exec, and a fork by such a task, is FailClosedRateEntry,
// and an exec or fork admission fault is FailClosedRateAdmission, both
// counted against an attempt and reported outside Total. Its remaining exclusions are the fork path's
// pending-receipt quarantine (a source refusal, as above) and another LSM's
// earlier deny, which is not ours to count.
const FailClosedRateClasses = 10

// Indices of the G019 M0 classes in a FailClosedRateVerdict.
const (
	FailClosedRateQualify    = 6
	FailClosedRatePending    = 7
	FailClosedRateOpenParent = 8
	FailClosedRateGap        = 9
)

// FailClosedRateCounters is the witness map size of a product-publisher
// object: the classes, then FailClosedRateWorkRetry, the WORK start
// retry-bound exhaustions (SE_PROFILE_WORK_RETRIES), then
// FailClosedRateEntry, FailClosedRateAdmission, FailClosedRateAdoption,
// FailClosedRateQuota and FailClosedRateUnsupported. Objects built without the
// product publisher have only the classes and WorkRetry
// (FailClosedRateLegacyCounters).
//
// WorkRetry is a subset already counted as a source or evaluation refusal
// (or a refused terminal fallback). ENTRY counts an exec or a fork on an
// OWNED route by a task with no TASK at all (no se_opaque_keys entry: a
// runtime exec entry such as kubectl exec, or a migration in); a failed open
// with a TASK present stays FailClosedRateOpenParent (exec) or a source
// refusal (fork). Such a task is refused by design (Strict denies, Audit
// leaves it unevaluated): it is not an enforcement fault of a managed task,
// so it never counts toward Total (SUB-10297). Its exec still emits one
// fault event (Strict deny, Audit would-deny), so it stays visible.
// ADMISSION counts every exec admission fault of the exec reader (a STRICT,
// AUDIT or INVARIANT route-claim fault: a latched/adopting/reserved route, a
// degraded exec-capsule admission, a frozen-class mismatch); Strict and
// invariant faults deny, Audit faults allow, and neither is silent any more.
// Each ADMISSION is also an exec attempt, or, for a fork's admission fault
// (the task_alloc source's claim, or the constructor target's re-admission),
// the birth attempt the source counted: one class per attempt. ENTRY and
// ADMISSION are reported apart and never added to a verdict's Total;
// ADMISSION degrades the node by its own rate.
// ADOPTION counts an exec or a fork refused only because its route's adoption
// was refused for the container's own condition (the kernel's
// SE_ROUTE_ADOPTION_OWN, ErrSharedAdoptionRefused.Own): AdoptionIdentity (a
// container that outlived its agent and whose tasks are no longer only its
// init's), AdoptionThreadExited, AdoptionCloneRefused, or a root or user
// namespace proven not the host's (AdoptionRootNotNamespaceRoot,
// AdoptionUserNamespaceNotHost, not when unprovable). The verdict is the
// ADMISSION fault's, but nothing in the engine failed: it is no attempt (so it
// dilutes no rate), is part of no rate and never makes the node NotReady. It
// keeps the node Degraded while it happens. Every other refused adoption
// stays an ADMISSION fault, in the rate.
const (
	FailClosedRateWorkRetry = FailClosedRateClasses
	FailClosedRateEntry     = FailClosedRateClasses + 1
	FailClosedRateAdmission = FailClosedRateClasses + 2
	FailClosedRateAdoption  = FailClosedRateClasses + 3
	// QUOTA counts a birth or exec refused only because its own container is
	// at its fixed TASK or WORK share. Like ADOPTION it is no engine fault:
	// it is not in Total, and its attempts are taken out of the denominator
	// so a container that retries cannot dilute a real fault of a neighbour.
	FailClosedRateQuota = FailClosedRateClasses + 4
	// UNSUPPORTED counts a fork IG does not support: a fork by a kernel worker
	// task that IG did not see qualified, or another fork that IG does not
	// support. Like QUOTA it is no engine fault: it is not in Total, and its
	// attempts are taken out of the denominator, so these routine forks cannot
	// dilute a real fault of a neighbour. Only a parent cleanly not-qualified
	// is UNSUPPORTED; an inconsistent (quarantined, cookie-mismatched) parent
	// stays a real fault in Total.
	FailClosedRateUnsupported    = FailClosedRateClasses + 5
	FailClosedRateLegacyCounters = FailClosedRateClasses + 1
	FailClosedRateCounters       = FailClosedRateClasses + 6
)

// FailClosedRateAttempts is the opaque_real_attempts witness of a
// product-publisher object: every OWNED birth claim [0] and every exec
// admission [1] (OWNED, or an ADMISSION fault; never ADOPTION). Their sum
// minus QUOTA and UNSUPPORTED is the denominator of every rate (Total, ENTRY,
// ADMISSION); Total is at most their sum minus ENTRY, ADMISSION, QUOTA and
// UNSUPPORTED.
const FailClosedRateAttempts = 2

// FailClosedRateCells validates a fail-closed rate witness map size: 16
// with the product publisher (ENTRY, ADMISSION, ADOPTION, QUOTA and
// UNSUPPORTED present), 11 without.
func FailClosedRateCells(maxEntries uint32) (int, error) {
	switch maxEntries {
	case FailClosedRateCounters, FailClosedRateLegacyCounters:
		return int(maxEntries), nil
	}
	return 0, fmt.Errorf("fail-closed rate witness has %d cells, want %d or %d", maxEntries, FailClosedRateCounters, FailClosedRateLegacyCounters)
}

var failClosedRateClassNames = [FailClosedRateClasses]string{
	"quota-limit", "source-refusal", "missing-target",
	"eval-work-refusal", "storage-refusal", "construct-failure",
	"qualify-fault", "pending-quarantine", "open-parent-failure", "gap-refusal",
}

// Runtime reporting rule (G025, user-approved), applied at runtime by the
// live node's witness poller (sharedLiveFailClosed, NodeEnforcer
// FailClosedHealth) over two sliding windows:
//   - Degraded when the FailClosedRateDegradedWindow verdict at
//     FailClosedRateDegradedThreshold is Degraded, i.e. on any fail-closed
//     refusal (Strict) or unevaluated child (Audit) within 60 s;
//   - NotReady when the FailClosedRateNotReadyWindow verdict at
//     FailClosedRateNotReadyThreshold is Degraded, i.e. a rate above 0.1%
//     over 5 min;
//   - unknown, never zero, when the witness is missing or unreadable or
//     FailClosedRate returns an error; unknown is NotReady-equivalent.
const (
	FailClosedRateDegradedWindow    = time.Minute
	FailClosedRateDegradedThreshold = 0.0
	FailClosedRateNotReadyWindow    = 5 * time.Minute
	FailClosedRateNotReadyThreshold = 0.001
)

// ConcurrentBirthCapacity is the burst capacity of one binding (G019 burst
// gate, user decision "gate at capacity"): the number of concurrent births a
// per-binding WORK quota W admits with no fail-closed refusal. syncReturn is
// whether the object returns WORK credit synchronously at settle
// (ENFORCE_EXEC_POOL_OPAQUE_WORK_SYNC_RETURN_CANDIDATE, option C; its
// witness map opaque_real_work_sync is the signal).
//
// An in-flight child holds at most two WORK charges at once (its birth WORK
// and its exec evaluation WORK) and the binding's managed parent retains
// one, so the static bound is (W-1)/2: 3 at 64/8, 7 at 128/16, 15 at 128/32
// (the product profile: 8 zero-gated burst streams need W >= 17 and W is a
// power of two) and 256/32.
//
//   - With the synchronous return a WORK credit is held only from its charge
//     until the settling program returns: the birth WORK within the fork,
//     the evaluation WORK from the exec check to the exec terminal, never
//     waiting for the userspace reaper. The capacity is the static bound
//     (W-1)/2 (user decision: the conservative bound is gated). A child
//     then holds at most one WORK at a time, so the measured bound per
//     forking parent thread is about W - retained - 1; it is recorded as
//     information only, never gated.
//
//   - Without it (ADVISORY, TEST ONLY: G019 lead decision (b); the product
//     object requires the synchronous return, by #error in the source and
//     by product admission, and nothing in the product path may use this
//     branch) the WORK credits of an exited child come back
//     asynchronously through the product reaper and nothing throttles forks
//     meanwhile. Non-sync bursts are measured (every refusal counted in its
//     class), never zero-gated: chain15 fs6x20 refused at (W-3)/2 in 4 of
//     160 runs on the test kernels under 1-3 ms reap latency. Measured back to back (G019 chain6/chain7, 128/16) refusals
//     came from reaper stalls; the capacity reserves one late child,
//     (W-3)/2: 2 at 64/8, 6 at 128/16, 14 at 256/32 (0 for W < 5). It is a
//     measured claim, not a guarantee: reaper scheduling latency has no
//     hard bound. Sizing rule (option B) for such objects:
//
//     W >= 1 + 2*(concurrent births + λ*D)
//
// with λ the binding's birth rate and D the reap-latency tail of the
// qualified kernels. Births beyond the capacity are never admitted silently:
// each refused evaluation WORK (or birth) fails closed (Strict refusal,
// Audit unevaluated child), is counted in its opaque_real_fail_closed_rates
// class, and degrades the node under the runtime reporting rule below. A
// synchronous return that stopped early (opaque_real_work_sync pending,
// fault or stuck) is Degraded too: that WORK waits for the reaper.
func ConcurrentBirthCapacity(workQuota uint32, syncReturn bool) uint32 {
	if syncReturn {
		if workQuota < 1 {
			return 0
		}
		return (workQuota - 1) / 2
	}
	if workQuota < 3 {
		return 0
	}
	return (workQuota - 3) / 2
}

// FailClosedRateVerdict is the degraded verdict for one sampling window.
type FailClosedRateVerdict struct {
	// Failures is the per-class counter delta over the window.
	Failures [FailClosedRateClasses]uint64
	// Total is the sum of Failures.
	Total uint64
	// Rate is Total per managed attempt (0 when attempts is 0).
	Rate float64
	// Degraded is true when Total is nonzero and Rate exceeds the
	// threshold (a threshold of 0 degrades on any failure).
	Degraded bool
	// Entry and EntryRate are the ENTRY delta and its rate per attempt
	// (FailClosedProductRate only). Entry is never part of Total and never
	// sets Degraded.
	Entry     uint64
	EntryRate float64
	// Admission and AdmissionRate are the ADMISSION delta and its rate per
	// attempt (FailClosedProductRate only). Admission is never part of
	// Total; an AdmissionRate above the threshold sets Degraded.
	Admission     uint64
	AdmissionRate float64
	// Adoption is the ADOPTION delta (FailClosedProductRate only). It has no
	// rate and never sets Degraded: the live node reports it as Degraded
	// (sharedLiveFailClosed).
	Adoption uint64
	// Quota and Unsupported are the QUOTA (own-share refusal) and UNSUPPORTED
	// (a fork IG does not support) deltas (FailClosedProductRate only). Neither is
	// in Total or in a rate - both are taken out of the denominator - but the
	// live node reports either as Degraded while it happens, never NotReady,
	// the same as Adoption: refusals are occurring, the node is not Healthy,
	// but no engine fault took it NotReady.
	Quota       uint64
	Unsupported uint64
	// Barrier and BarrierRate are the root barrier's predicate faults
	// (root_barrier_faults, Strict denied plus Audit allowed) and their rate
	// per attempt (FailClosedRootBarrier, product objects only). Like
	// ADMISSION, Barrier is never part of Total and a BarrierRate above the
	// threshold sets Degraded.
	Barrier     uint64
	BarrierRate float64
	// ExecMap and ExecMapRate are the executable-mapping gate's faults
	// (exec_map_faults: route invariant faults, all denied, plus UNKNOWN
	// results) and their rate per attempt (FailClosedExecMap, product
	// objects only). A class of its own, like the barrier: never part of
	// Total, and an ExecMapRate above the threshold sets Degraded.
	ExecMap     uint64
	ExecMapRate float64
}

// FailClosedRate maps two snapshots of the fail-closed rate witness to a
// degraded verdict. attempts is the number of managed births and execs in
// the window, as counted by the caller. A counter that moved backwards
// (reset or reload), or more failures than attempts, is an error (the
// verdict is unknown), never a zero rate.
//
// This is a pure function. The live node applies the runtime reporting rule
// above through FailClosedProductRate (sharedLiveFailClosed); a missing or
// unreadable witness is never a zero rate.
func FailClosedRate(before, after [FailClosedRateClasses]uint64, attempts uint64, threshold float64) (FailClosedRateVerdict, error) {
	var v FailClosedRateVerdict
	if math.IsNaN(threshold) || threshold < 0 || threshold > 1 {
		return v, fmt.Errorf("fail-closed rate threshold %v outside [0, 1]", threshold)
	}
	for i := range after {
		if after[i] < before[i] {
			return v, fmt.Errorf("fail-closed %s counter moved backwards (%d -> %d)",
				failClosedRateClassNames[i], before[i], after[i])
		}
		v.Failures[i] = after[i] - before[i]
		if v.Total+v.Failures[i] < v.Total {
			return v, fmt.Errorf("fail-closed rate total overflows")
		}
		v.Total += v.Failures[i]
	}
	// Every counted failure refuses one counted attempt; more failures
	// than attempts means the two counts disagree.
	if v.Total > attempts {
		return v, fmt.Errorf("fail-closed total %d exceeds %d attempts", v.Total, attempts)
	}
	if attempts > 0 {
		v.Rate = float64(v.Total) / float64(attempts)
	}
	v.Degraded = v.Total > 0 && v.Rate > threshold
	return v, nil
}

// FailClosedProductRate is FailClosedRate over two snapshots of a
// product-publisher object's witnesses: the 16-cell rate witness and the
// opaque_real_attempts births/execs. attempts is births + execs; minus QUOTA
// and UNSUPPORTED it is the shared denominator of Total, ENTRY and ADMISSION.
// Every counted failure is exactly one attempt (an ADMISSION fault never also
// counts another class), so Total + Entry + Admission + Quota + Unsupported >
// attempts (or any counter moving backwards) is an error: the verdict is
// unknown, never zero. ADOPTION is no attempt and not part of that bound.
// Degraded: Total above the threshold, or ADMISSION above it.
func FailClosedProductRate(before, after [FailClosedRateCounters]uint64, attemptsBefore, attemptsAfter [FailClosedRateAttempts]uint64, threshold float64) (FailClosedRateVerdict, error) {
	v, _, err := failClosedProductRate(before, before, after, attemptsBefore, attemptsAfter, threshold)
	return v, err
}

// failClosedProductRate is FailClosedProductRate when the attempts start
// earlier than the failures (the live window allows for work in flight at its
// base): ownBefore is the rate witness at the attempts' start. QUOTA and
// UNSUPPORTED are taken out of the denominator over that same interval, so
// own-share refusals before the base cannot dilute the window; the bounds and
// the reported Quota and Unsupported stay over before..after. It also returns
// the denominator, for the root barrier and exec-map rates of the same window.
func failClosedProductRate(ownBefore, before, after [FailClosedRateCounters]uint64, attemptsBefore, attemptsAfter [FailClosedRateAttempts]uint64, threshold float64) (FailClosedRateVerdict, uint64, error) {
	var attempts uint64
	for i := range attemptsAfter {
		if attemptsAfter[i] < attemptsBefore[i] {
			return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed attempts[%d] moved backwards (%d -> %d)", i, attemptsBefore[i], attemptsAfter[i])
		}
		d := attemptsAfter[i] - attemptsBefore[i]
		if attempts+d < attempts {
			return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed attempts overflow")
		}
		attempts += d
	}
	if after[FailClosedRateEntry] < before[FailClosedRateEntry] {
		return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed entry counter moved backwards (%d -> %d)", before[FailClosedRateEntry], after[FailClosedRateEntry])
	}
	entry := after[FailClosedRateEntry] - before[FailClosedRateEntry]
	if after[FailClosedRateAdmission] < before[FailClosedRateAdmission] {
		return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed admission counter moved backwards (%d -> %d)", before[FailClosedRateAdmission], after[FailClosedRateAdmission])
	}
	admission := after[FailClosedRateAdmission] - before[FailClosedRateAdmission]
	if after[FailClosedRateAdoption] < before[FailClosedRateAdoption] {
		return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed adoption counter moved backwards (%d -> %d)", before[FailClosedRateAdoption], after[FailClosedRateAdoption])
	}
	if after[FailClosedRateQuota] < before[FailClosedRateQuota] {
		return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed quota counter moved backwards (%d -> %d)", before[FailClosedRateQuota], after[FailClosedRateQuota])
	}
	quota := after[FailClosedRateQuota] - before[FailClosedRateQuota]
	if after[FailClosedRateUnsupported] < before[FailClosedRateUnsupported] {
		return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed unsupported counter moved backwards (%d -> %d)", before[FailClosedRateUnsupported], after[FailClosedRateUnsupported])
	}
	unsupported := after[FailClosedRateUnsupported] - before[FailClosedRateUnsupported]
	// Each QUOTA (own-share refusal) and UNSUPPORTED (a fork IG does not support)
	// is one attempt the engine did not fault; neither is ENTRY or ADMISSION.
	// Take both out of the denominator so one container's own-share or
	// unsupported forks cannot dilute a neighbour's real fault.
	if entry > attempts || admission > attempts-entry || quota > attempts-entry-admission || unsupported > attempts-entry-admission-quota {
		return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed entry %d + admission %d + quota %d + unsupported %d exceed %d attempts", entry, admission, quota, unsupported, attempts)
	}
	var b, a [FailClosedRateClasses]uint64
	copy(b[:], before[:])
	copy(a[:], after[:])
	v, err := FailClosedRate(b, a, attempts-entry-admission-quota-unsupported, threshold)
	if err != nil {
		return FailClosedRateVerdict{}, 0, err
	}
	// FailClosedRate checked Total <= attempts - entry - admission - quota -
	// unsupported; rates are per attempt with ENTRY and ADMISSION included but
	// QUOTA and UNSUPPORTED taken out, so a container at its own share or
	// doing unsupported forks cannot dilute a neighbour's fault. They are taken
	// out from ownBefore, where the attempts start. A refusal in flight there
	// (its attempt read before it, its count after) can make them exceed the
	// attempts: the denominator then keeps every attempt that failed or was
	// admitted (Total + ENTRY + ADMISSION), which the bound above allows.
	for _, i := range []int{FailClosedRateQuota, FailClosedRateUnsupported} {
		if before[i] < ownBefore[i] {
			return FailClosedRateVerdict{}, 0, fmt.Errorf("fail-closed counter %d moved backwards (%d -> %d)", i, ownBefore[i], before[i])
		}
	}
	own := after[FailClosedRateQuota] - ownBefore[FailClosedRateQuota] + after[FailClosedRateUnsupported] - ownBefore[FailClosedRateUnsupported]
	floor := v.Total + entry + admission
	denom := floor
	if attempts > own && attempts-own > floor {
		denom = attempts - own
	}
	v.Entry, v.Admission = entry, admission
	v.Adoption = after[FailClosedRateAdoption] - before[FailClosedRateAdoption]
	v.Quota, v.Unsupported = quota, unsupported
	if denom > 0 {
		v.Rate = float64(v.Total) / float64(denom)
		v.EntryRate = float64(entry) / float64(denom)
		v.AdmissionRate = float64(admission) / float64(denom)
	}
	v.Degraded = (v.Total > 0 && v.Rate > threshold) || (admission > 0 && v.AdmissionRate > threshold)
	return v, denom, nil
}

// FailClosedRootBarrier adds the root barrier class to a product verdict v
// (a class of its own, like ADMISSION, never added to Total). before and
// after are two snapshots of the barrier's fault count (root_barrier_faults,
// both cells), attempts the births plus execs of the same window
// (opaque_real_attempts, the denominator of FailClosedProductRate). A
// barrier fault is a route invariant fault of the covered task's cgroup
// route, judged on a root or mount operation, not on an attempt: it is not
// bounded by attempts. With no attempt in the window each fault counts as a
// whole attempt (BarrierRate = Barrier), so it is never diluted to zero. A
// count that moved backwards is an error: the verdict is unknown.
func FailClosedRootBarrier(v *FailClosedRateVerdict, before, after, attempts uint64, threshold float64) error {
	return failClosedOwnClass(v, &v.Barrier, &v.BarrierRate, "root barrier", before, after, attempts, threshold)
}

// FailClosedExecMap adds the executable-mapping gate class to a product
// verdict v, with the rule of FailClosedRootBarrier. before and after are
// two snapshots of exec_map_faults (both cells summed). A gate fault is
// judged on a mapping, not on an attempt, so it is not bounded by attempts
// either.
func FailClosedExecMap(v *FailClosedRateVerdict, before, after, attempts uint64, threshold float64) error {
	return failClosedOwnClass(v, &v.ExecMap, &v.ExecMapRate, "executable-mapping gate", before, after, attempts, threshold)
}

// failClosedOwnClass is a fault class outside Total (FailClosedRootBarrier).
func failClosedOwnClass(v *FailClosedRateVerdict, count *uint64, rate *float64, name string, before, after, attempts uint64, threshold float64) error {
	if math.IsNaN(threshold) || threshold < 0 || threshold > 1 {
		return fmt.Errorf("fail-closed rate threshold %v outside [0, 1]", threshold)
	}
	if after < before {
		return fmt.Errorf("%s fault counter moved backwards (%d -> %d)", name, before, after)
	}
	*count = after - before
	*rate = 0
	if *count == 0 {
		return nil
	}
	*rate = float64(*count)
	if attempts > 0 {
		*rate /= float64(attempts)
	}
	if *rate > threshold {
		v.Degraded = true
	}
	return nil
}
