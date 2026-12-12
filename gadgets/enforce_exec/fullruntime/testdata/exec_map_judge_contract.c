/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Host contract for the executable-mapping gate's verdict
 * (full/shared_exec_map_judge.h): the ACTUAL em_judge, em_verdict and
 * em_refuse, with the BPF side (cover reads, image lookup, the K3 re-check
 * under the route lock, counters, events) stubbed and scripted. One mapping
 * gives one judged count, one reason cell and at most one event, whose
 * reason is the real cell; em_judge's last pass decides (the K3 re-check
 * is final there), so a route that moves is never reported UNKNOWN. */
#include <linux/bpf.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void bpf_spin_lock(struct bpf_spin_lock *l)
{
	(void)l;
}
static void bpf_spin_unlock(struct bpf_spin_lock *l)
{
	(void)l;
}
#include "shared_snapshot.h"
#include "shared_k3.h"
#include "shared_exec_map_cells.h"

struct file {
	int id;
};

#define AUDIT 1
#define STRICT 2

static struct {
	/* exec_map_cover, per call: class (0 none, 1, 2, 3) and consistent. */
	int cover_class[4], cover_consistent[4], covers;
	/* exec_map_still, per call. */
	int still[4], stills;
	int image; /* em_class_*: 1 image, 0 not, -1 unknown */
	/* em_k3_would_deny: RETRY while not final, then final_verdict. */
	int final_verdict, k3_calls, k3_final_calls;
	unsigned counts[EM_CELLS], faults[2];
	int emits, emit_class;
	__u32 emit_reason;
} st;

static void reset(void)
{
	memset(&st, 0, sizeof(st));
	for (int i = 0; i < 4; i++) {
		st.cover_class[i] = AUDIT;
		st.cover_consistent[i] = 1;
		st.still[i] = 1;
	}
	st.final_verdict = SE_K3_AUDIT;
}

static void em_count(__u32 slot, __u32 cell)
{
	(void)slot;
	assert(cell < EM_CELLS);
	st.counts[cell]++;
}
static void em_fault(__u32 cell)
{
	assert(cell < 2);
	st.faults[cell]++;
}
static void em_emit(const struct em_cover *c, int class, __u32 reason,
		    struct file *file, struct file *path_file)
{
	(void)c;
	(void)file;
	(void)path_file;
	st.emits++;
	st.emit_class = class;
	st.emit_reason = reason;
}
static int em_k3_would_deny(const struct em_cover *c, int final)
{
	(void)c;
	st.k3_calls++;
	if (!final)
		return SE_K3_RETRY; /* the route moved: judge again */
	st.k3_final_calls++;
	return st.final_verdict;
}
static int em_probe_judge(struct file *file, __u32 hook)
{
	(void)file;
	(void)hook;
	return 0;
}
static int exec_map_cover(struct em_cover *c)
{
	assert(st.covers < 4);
	memset(c, 0, sizeof(*c));
	c->slot = 3;
	c->known = 1;
	c->flags = SE_EXEC_MAP_JUDGE;
	c->consistent = st.cover_consistent[st.covers];
	return st.cover_class[st.covers++];
}
static int exec_map_still(const struct em_cover *c)
{
	(void)c;
	assert(st.stills < 4);
	return st.still[st.stills++];
}
static int em_anon_file(struct file *file)
{
	(void)file;
	return 0;
}
static int em_is_exe(struct file *file, int vma_file)
{
	(void)file;
	(void)vma_file;
	return 0;
}
static int em_class_outer(struct file *file, __u64 handle, __u32 dev)
{
	(void)file;
	(void)handle;
	(void)dev;
	return st.image;
}
static int em_class_vma(struct file *file, __u64 handle, __u32 dev)
{
	return em_class_outer(file, handle, dev);
}

#include "shared_exec_map_judge.h"

static struct file f = { 1 };

/* Exactly one judged count, one cell, the expected verdict counter. */
static void once(__u32 cell, __u32 verdict, __u32 hook)
{
	assert(st.counts[EM_JUDGED] == 1);
	assert(st.counts[EM_MPROTECT] == (hook == EM_HOOK_MPROTECT));
	assert(st.counts[cell] == 1);
	for (__u32 i = EM_ALLOW_IMAGE; i <= EM_DEV_ZERO_CELL; i++)
		if (i != cell && i != EM_DENIED && i != EM_WOULD_DENY &&
		    i != EM_RACE && i != EM_MPROTECT)
			assert(!st.counts[i]);
	assert(st.counts[EM_DENIED] == (verdict == EM_DENIED));
	assert(st.counts[EM_WOULD_DENY] == (verdict == EM_WOULD_DENY));
}

/* An Audit would-deny whose route moved: the first pass re-checks not
 * final and judges again; the second (last) pass decides with the real
 * cell. Before, every pass re-checked not final, so the last pass's
 * EM_RETRY fell into the tail: EM_UNKNOWN counted too, the event's reason
 * EM_UNKNOWN. */
static void route_moves(void)
{
	for (__u32 hook = EM_HOOK_MMAP; hook <= EM_HOOK_MPROTECT; hook++) {
		reset();
		assert(em_judge(&f, hook == EM_HOOK_MPROTECT, 0, hook) == 0);
		assert(st.covers == 2 && st.k3_calls == 2 &&
		       st.k3_final_calls == 1);
		once(EM_NOT_IMAGE, EM_WOULD_DENY, hook);
		assert(st.counts[EM_RACE] == 1);
		assert(st.emits == 1 && st.emit_class == AUDIT &&
		       st.emit_reason == (EM_NOT_IMAGE | hook << 8));
	}
	/* Turned Strict at the last re-check: denied with the real cell. */
	reset();
	st.final_verdict = SE_K3_DENY;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == -EM_EACCES);
	once(EM_NOT_IMAGE, EM_DENIED, EM_HOOK_MMAP);
	assert(st.emits == 1 && st.emit_class == STRICT &&
	       st.emit_reason == (EM_NOT_IMAGE | EM_HOOK_MMAP << 8));
	/* No live route (or a gate fault) on the last pass: still an Audit
	 * would-deny, emitted and counted. */
	reset();
	st.final_verdict = SE_K3_UNSELECTED;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
	once(EM_NOT_IMAGE, EM_WOULD_DENY, EM_HOOK_MMAP);
	assert(st.emits == 1 && st.emit_reason == EM_NOT_IMAGE + 0x100);
	/* UNKNOWN provenance, Audit: the same, reason UNKNOWN, no fault. */
	reset();
	st.image = -1;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
	once(EM_UNKNOWN, EM_WOULD_DENY, EM_HOOK_MMAP);
	assert(!st.faults[EM_FAULT_UNKNOWN]);
}

/* The record was inconsistent at the first read: the only verdict is the
 * last pass, final from the start; nothing is judged twice. */
static void retried_cover(void)
{
	reset();
	st.cover_consistent[0] = 0;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
	assert(st.covers == 2 && st.k3_calls == 1 && st.k3_final_calls == 1);
	once(EM_NOT_IMAGE, EM_WOULD_DENY, EM_HOOK_MMAP);
	assert(st.counts[EM_RACE] == 1 && st.emits == 1);
}

/* Two publishes during the image lookups: UNKNOWN, judged once. */
static void two_publishes(void)
{
	reset();
	st.still[0] = st.still[1] = 0;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
	once(EM_UNKNOWN, EM_WOULD_DENY, EM_HOOK_MMAP);
	assert(st.counts[EM_RACE] == 1 && st.emits == 1 &&
	       st.emit_reason == EM_UNKNOWN + 0x100);
	reset();
	st.cover_class[0] = st.cover_class[1] = STRICT;
	st.still[0] = st.still[1] = 0;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == -EM_EACCES);
	once(EM_UNKNOWN, EM_DENIED, EM_HOOK_MMAP);
	assert(st.faults[EM_FAULT_UNKNOWN] == 1 && !st.k3_calls);
}

/* Strict never re-checks; an image file is allowed and uncounted beyond
 * its cell. */
static void plain(void)
{
	reset();
	st.cover_class[0] = STRICT;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == -EM_EACCES);
	once(EM_NOT_IMAGE, EM_DENIED, EM_HOOK_MMAP);
	assert(!st.k3_calls && st.emits == 1 && !st.counts[EM_RACE]);
	reset();
	st.image = 1;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
	once(EM_ALLOW_IMAGE, 0, EM_HOOK_MMAP);
	assert(!st.k3_calls && !st.emits);
}

/* The fail-closed fault counts the class em_refuse decided: an Audit
 * UNKNOWN whose last K3 re-check finds the route Strict is denied as a
 * Strict UNKNOWN and counted once (EM_FAULT_UNKNOWN, read by health); one
 * that stays Audit, or has no live route, is not. Before, the fault read
 * the caller's (Audit) class and a K3 Strict UNKNOWN deny counted none. */
static void k3_unknown_fault(void)
{
	/* A verdict pass: unknown provenance. */
	reset();
	st.image = -1;
	st.final_verdict = SE_K3_DENY;
	st.cover_consistent[0] = 0; /* first pass final */
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == -EM_EACCES);
	once(EM_UNKNOWN, EM_DENIED, EM_HOOK_MMAP);
	assert(st.faults[EM_FAULT_UNKNOWN] == 1 && !st.faults[EM_FAULT_ROUTE]);
	assert(st.emits == 1 && st.emit_class == STRICT &&
	       st.emit_reason == EM_UNKNOWN + 0x100);
	for (int v = SE_K3_AUDIT; v <= SE_K3_UNSELECTED; v += 3) {
		reset();
		st.image = -1;
		st.final_verdict = v;
		st.cover_consistent[0] = 0;
		assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
		once(EM_UNKNOWN, EM_WOULD_DENY, EM_HOOK_MMAP);
		assert(!st.faults[EM_FAULT_UNKNOWN] && st.emit_class == AUDIT);
	}
	/* The two-publish tail: Audit turned Strict counts the fault once. */
	reset();
	st.still[0] = st.still[1] = 0;
	st.final_verdict = SE_K3_DENY;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == -EM_EACCES);
	once(EM_UNKNOWN, EM_DENIED, EM_HOOK_MMAP);
	assert(st.faults[EM_FAULT_UNKNOWN] == 1 && st.emits == 1);
	/* A final pass whose K3 re-check still asks to judge again (never in
	 * the kernel; the 6.12 verifier cannot prove it): the incoming Audit
	 * class decides, em_judge never returns EM_RETRY (an LSM exit of 1).
	 * Both the final verdict pass and the two-publish tail. */
	reset();
	st.image = -1;
	st.final_verdict = SE_K3_RETRY;
	st.cover_consistent[0] = 0;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
	once(EM_UNKNOWN, EM_WOULD_DENY, EM_HOOK_MMAP);
	assert(!st.faults[EM_FAULT_UNKNOWN] && st.emit_class == AUDIT);
	reset();
	st.still[0] = st.still[1] = 0;
	st.final_verdict = SE_K3_RETRY;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == 0);
	once(EM_UNKNOWN, EM_WOULD_DENY, EM_HOOK_MMAP);
	assert(!st.faults[EM_FAULT_UNKNOWN] && st.emits == 1);
	/* A Strict UNKNOWN verdict pass: once, never re-checked. */
	reset();
	st.cover_class[0] = STRICT;
	st.image = -1;
	assert(em_judge(&f, 0, 0, EM_HOOK_MMAP) == -EM_EACCES);
	once(EM_UNKNOWN, EM_DENIED, EM_HOOK_MMAP);
	assert(st.faults[EM_FAULT_UNKNOWN] == 1 && !st.k3_calls);
}

int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} scenarios[] = {
		{ "route-moves", route_moves },
		{ "retried-cover", retried_cover },
		{ "two-publishes", two_publishes },
		{ "plain", plain },
		{ "k3-unknown-fault", k3_unknown_fault },
	};
	if (argc != 2)
		return 2;
	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++)
		if (!strcmp(argv[1], scenarios[i].name)) {
			scenarios[i].run();
			printf("%s: PASS\n", argv[1]);
			return 0;
		}
	return 2;
}
