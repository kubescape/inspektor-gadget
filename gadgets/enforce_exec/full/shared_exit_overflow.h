/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef ENFORCE_EXEC_SHARED_EXIT_OVERFLOW_H
#define ENFORCE_EXEC_SHARED_EXIT_OVERFLOW_H

/* Exited children that keep their TASK charge (status only). When the exit
 * cannot record a tombstone (the binding's tombstone share is full, the
 * map is full, a busy bucket, an earlier lifetime's tombstone), the exit
 * leaves the TASK charge and its LIVE owner meta to task_free. Such a child
 * is a zombie its parent has not reaped, yet the leak check reads its
 * charge as a live owner. These helpers count them per binding so user
 * space reports them as unreaped (SharedBindingStatus.Unreaped).
 *
 * The includer supplies the two fixed-size arrays:
 *   SE_XO_MARK(slot)     __u64 * : per TASK slot, the locator of the
 *                        lifetime counted at exit, 0 when none;
 *   SE_XO_GAUGE(account) struct se_exit_overflow_gauge * : per binding.
 *
 * Exactly once per lifetime: the exit CAS 0 -> locator on the slot's mark
 * raises held; only the free whose CAS locator -> 0 wins lowers it, so held
 * never underflows and a recycled slot (a new locator) never lowers it
 * twice. A mark the exit finds already set (a mark the free did not clear)
 * is not overwritten: the child is not counted and faults rises, which user
 * space reads as an unknown count, never as a smaller one. Nothing here
 * changes a verdict, a charge or a return. */
struct se_exit_overflow_gauge {
	__u64 held, faults;
};
_Static_assert(sizeof(struct se_exit_overflow_gauge) == 16,
	       "exit overflow gauge wire");

/* At exit, after a refused tombstone insert of the lifetime locator, whose
 * TASK charge is slot of binding account. */
static __always_inline void se_xo_mark(__u32 slot, __u32 account,
				       __u64 locator)
{
	struct se_exit_overflow_gauge *gauge = SE_XO_GAUGE(account);
	if (!gauge)
		return;
	__u64 *mark = SE_XO_MARK(slot);
	if (!mark || !locator ||
	    __sync_val_compare_and_swap(mark, 0, locator) != 0) {
		__sync_fetch_and_add(&gauge->faults, 1);
		return;
	}
	__sync_fetch_and_add(&gauge->held, 1);
}

/* At free, before the death settles the charge: clear this exact
 * lifetime's mark and lower its binding's gauge. Another locator at the
 * slot (none, or a later lifetime's) is left alone. */
static __always_inline void se_xo_clear(__u32 slot, __u32 account,
					__u64 locator)
{
	__u64 *mark = SE_XO_MARK(slot);
	if (!mark || !locator ||
	    __sync_val_compare_and_swap(mark, locator, 0) != locator)
		return;
	struct se_exit_overflow_gauge *gauge = SE_XO_GAUGE(account);
	if (gauge)
		__sync_fetch_and_add(&gauge->held, -1);
}

#endif
