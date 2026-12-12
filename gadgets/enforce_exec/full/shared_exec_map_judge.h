/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* The executable-mapping gate's verdict (shared_exec_map.h includes it):
 * em_refuse, em_verdict and em_judge, in a header of their own so that a
 * host contract (fullruntime/testdata/exec_map_judge_contract.c) drives
 * them with the includer's helpers stubbed. The includer defines struct
 * em_cover, the EM_* constants, em_count, em_fault, em_emit,
 * em_k3_would_deny, em_probe_judge, exec_map_cover, exec_map_still,
 * em_anon_file, em_is_exe, em_class_vma and em_class_outer, and includes
 * shared_k3.h. */
#ifndef ENFORCE_EXEC_SHARED_EXEC_MAP_JUDGE_H
#define ENFORCE_EXEC_SHARED_EXEC_MAP_JUDGE_H

/* The verdict of one judged mapping. cell is the reason. Returns 0,
 * -EACCES, or (an Audit would-deny whose route moved, final 0) EM_RETRY.
 * final: the caller's last pass, never EM_RETRY: the K3 re-check does not
 * ask to judge again on a final pass, and should it, the incoming class
 * (Audit, the only one re-checked) decides, as UNSELECTED does. The 6.12
 * verifier does not prove the first part, and an LSM exit of 1 is
 * refused (AL2023 6.12, both arches; 6.18 proves it). The fail-closed fault
 * (EM_FAULT_UNKNOWN: a Strict UNKNOWN) is counted here, against the class
 * this call decided: an Audit UNKNOWN that the K3 re-check turns into a
 * Strict deny is a Strict UNKNOWN too. An Audit UNKNOWN denies nothing; it
 * is counted (EM_UNKNOWN) and reported, never NotReady. */
static __always_inline int em_refuse(const struct em_cover *c, int class,
				     __u32 cell, __u32 hook, struct file *file,
				     struct file *path_file, int final)
{
	if (class != 2) {
		int k3 = se_k3_refuse_class(em_k3_would_deny(c, final), class);
		if (k3 < 0 && !final)
			return EM_RETRY;
		if (k3 >= 0)
			class = k3;
	}
	em_emit(c, class, cell | hook << 8, file, path_file);
	if (class == 2 && cell == EM_UNKNOWN)
		em_fault(EM_FAULT_UNKNOWN);
	if (class == 2) {
		em_count(c->slot, EM_DENIED);
		return -EM_EACCES;
	}
	em_count(c->slot, EM_WOULD_DENY);
	return 0;
}

/* One verdict against the record c that exec_map_cover read whole
 * (c->consistent). how: vma_file (bit 0: file is a vma's file, at
 * file_mprotect), modified (bit 1: the mapping has an anon_vma), final
 * (bit 2: em_judge's last pass), hook << 8.
 * Returns 0, -EACCES, or EM_RETRY when a publish moved the record during the
 * image lookup, or (not final) a K3 re-check saw the route move: the caller
 * judges again against the new record. On the last pass the K3 re-check
 * decides with the real cell (em_refuse final), never EM_RETRY. */
static __attribute__((noinline)) int em_verdict(struct em_cover *c, int class,
						struct file *file, __u32 how)
{
	int vma_file = how & 1, modified = (how >> 1) & 1,
	    final = (how >> 2) & 1;
	__u32 hook = how >> 8;
	if (!c || !(c->flags & SE_EXEC_MAP_JUDGE))
		return 0;
	__u32 slot = c->slot;
	struct file *path_file = vma_file ? 0 : file;
	__u32 cell;
	int refuse = 1;
	int anon = file ? em_anon_file(file) : EM_ANON;
	if (anon < 0) {
		cell = EM_UNKNOWN;
	} else if (anon > 0 || modified) {
		cell = modified && !anon ? EM_MODIFIED : (__u32)anon;
		refuse = !!(c->flags & SE_EXEC_MAP_DENY_ANON);
	} else if ((c->flags & SE_EXEC_MAP_EXE_EXEMPT) &&
		   em_is_exe(file, vma_file)) {
		cell = EM_ALLOW_EXE;
		refuse = 0;
	} else {
		int image = -1;
		if (c->known)
			image = vma_file ?
					em_class_vma(file, c->handle, c->dev) :
					em_class_outer(file, c->handle, c->dev);
		if (!exec_map_still(c))
			return EM_RETRY;
		if (image == 1) {
			cell = EM_ALLOW_IMAGE;
			refuse = 0;
		} else {
			cell = image == 0 ? EM_NOT_IMAGE : EM_UNKNOWN;
		}
	}
	int r = refuse ? em_refuse(c, class, cell, hook, file, path_file,
				   final) :
			 0;
	/* A pass judged again counts nothing: one mapping, one judged count
	 * and one cell, those of the pass that decides. */
	if (r == EM_RETRY)
		return r;
	em_count(slot, EM_JUDGED);
	if (hook == EM_HOOK_MPROTECT)
		em_count(slot, EM_MPROTECT);
	em_count(slot, cell);
	return r;
}

/* Common body. file is the mapped file (null: MAP_ANONYMOUS); vma_file says
 * that it is a vma's file (file_mprotect); modified that the mapping has an
 * anon_vma. A publish that moves the record during a lookup gets one more
 * full verdict against the new ACTIVE record (all of its flags): a publish
 * must not break a mapping that both records allow. A second move is
 * UNKNOWN. */
static __always_inline int em_judge(struct file *file, int vma_file,
				    int modified, __u32 hook)
{
	__u32 how = (vma_file ? 1U : 0U) | (modified ? 2U : 0U) | hook << 8;
	struct em_cover c = {};
	int class = exec_map_cover(&c);
	if (!class)
		return em_probe_judge(file, hook);
	int retried = 0;
	if (class != 3 && !c.consistent) {
		/* A publish moved the record before it was read: read the new
		 * ACTIVE record once more. */
		em_count(c.slot, EM_RACE);
		retried = 1;
		class = exec_map_cover(&c);
		if (!class)
			return 0;
	}
	if (class == 3) {
		/* The class is unknown: fail closed, like the root barrier,
		 * with or without the gate. */
		em_fault(EM_FAULT_ROUTE);
		return -EM_EACCES;
	}
	if (c.consistent) {
		/* Final when the record was already read twice: no third
		 * pass, so the K3 re-check decides here (bit 2). */
		int r = em_verdict(&c, class, file, how | (retried ? 4U : 0U));
		if (r != EM_RETRY)
			return r;
		if (!retried) {
			em_count(c.slot, EM_RACE);
			class = exec_map_cover(&c);
			if (!class)
				return 0;
			if (class == 3) {
				em_fault(EM_FAULT_ROUTE);
				return -EM_EACCES;
			}
			if (c.consistent) {
				r = em_verdict(&c, class, file, how | 4U);
				if (r != EM_RETRY)
					return r;
			}
		}
	}
	/* Two publishes in one lookup: whether the gate is on, or the image
	 * fact, is not known. UNKNOWN: Strict denies, Audit reports. Judged
	 * here once (no pass before counted it); em_refuse counts the fault of
	 * the class it decides. */
	em_count(c.slot, EM_JUDGED);
	if (hook == EM_HOOK_MPROTECT)
		em_count(c.slot, EM_MPROTECT);
	em_count(c.slot, EM_UNKNOWN);
	return em_refuse(&c, class, EM_UNKNOWN, hook, file, vma_file ? 0 : file,
			 1);
}

#endif
