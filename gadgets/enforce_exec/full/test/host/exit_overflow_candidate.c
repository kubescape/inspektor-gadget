/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Host regression of full/shared_exit_overflow.h: the exit's count of an
 * exited child whose tombstone could not be recorded, and its clear at free
 * for the exact lifetime only. */
#include <linux/types.h>
#include <assert.h>
#include <stdio.h>
#define TASKS 8
#define BINDINGS 2
struct se_exit_overflow_gauge;
static __u64 marks[TASKS];
static struct se_exit_overflow_gauge *test_gauge(__u32 account);
#define SE_XO_MARK(slot) ((slot) < TASKS ? &marks[(slot)] : (__u64 *)0)
#define SE_XO_GAUGE(account) test_gauge(account)
#include "shared_exit_overflow.h"
static struct se_exit_overflow_gauge gauges[BINDINGS];
static struct se_exit_overflow_gauge *test_gauge(__u32 account)
{
	return account < BINDINGS ? &gauges[account] : 0;
}

int main(void)
{
	/* Exit of lifetime 0x4005 at slot 5 (binding 1): marked and counted. */
	se_xo_mark(5, 1, 0x4005);
	assert(marks[5] == 0x4005 && gauges[1].held == 1 && !gauges[1].faults);
	assert(!gauges[0].held && !gauges[0].faults);
	/* A free of another lifetime at the slot changes nothing. */
	se_xo_clear(5, 1, 0x8005);
	assert(marks[5] == 0x4005 && gauges[1].held == 1);
	/* A free with no locator changes nothing. */
	se_xo_clear(5, 1, 0);
	assert(marks[5] == 0x4005 && gauges[1].held == 1);
	/* A second exit finding the slot marked is not counted: a fault. */
	se_xo_mark(5, 1, 0x8005);
	assert(marks[5] == 0x4005 && gauges[1].held == 1 &&
	       gauges[1].faults == 1);
	/* The exact free clears it once; a repeated free does not underflow. */
	se_xo_clear(5, 1, 0x4005);
	assert(!marks[5] && !gauges[1].held);
	se_xo_clear(5, 1, 0x4005);
	assert(!marks[5] && !gauges[1].held);
	/* The recycled slot's next lifetime is counted and cleared on its own. */
	se_xo_mark(5, 1, 0x8005);
	assert(marks[5] == 0x8005 && gauges[1].held == 1);
	se_xo_clear(5, 1, 0x4005);
	assert(gauges[1].held == 1);
	se_xo_clear(5, 1, 0x8005);
	assert(!marks[5] && !gauges[1].held);
	/* An out-of-range slot is counted a fault; an out-of-range binding
	 * changes nothing. A zero locator is a fault, never a mark. */
	se_xo_mark(TASKS, 0, 0x4000 | TASKS);
	assert(gauges[0].faults == 1 && !gauges[0].held);
	se_xo_mark(1, BINDINGS, 0x4001);
	assert(!marks[1]);
	se_xo_mark(1, 0, 0);
	assert(!marks[1] && gauges[0].faults == 2 && !gauges[0].held);
	/* Several children of one binding sum; each free lowers by one. */
	for (__u32 slot = 0; slot < 4; slot++)
		se_xo_mark(slot, 0, 0x4000 | slot);
	assert(gauges[0].held == 4);
	for (__u32 slot = 0; slot < 4; slot++)
		se_xo_clear(slot, 0, 0x4000 | slot);
	assert(!gauges[0].held && gauges[0].faults == 2);
	puts("exit overflow host regressions: PASS");
	return 0;
}
