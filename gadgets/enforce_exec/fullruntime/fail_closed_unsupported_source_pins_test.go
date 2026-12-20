// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"os"
	"strings"
	"testing"
)

// TestFailClosedUnsupportedSourcePins pins the BPF source of the two
// product-publisher paths that refuse a fork IG does not support (-4,
// REAL_OWNER_RATE_UNSUPPORTED): a revert or a reordering of either fails here,
// in the unit-test job.
// Each pin is the exact source, whitespace removed (squashSpace), so the
// conditions, the mapping and the order cannot drift unnoticed.
func TestFailClosedUnsupportedSourcePins(t *testing.T) {
	raw, err := os.ReadFile("bpf/opaque_real_owner_child_candidate.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	verdict := squashSpace(src)

	// 1. The first -4 path keeps BOTH conditions: the parent is exactly
	// SE_TASK_LIVE (not flags != QUALIFIED, which would also match a
	// quarantined parent) AND the forking task carries the worker flag.
	// Dropping either half widens the path to adjacent real faults, which
	// must stay in Total. The LIVE test and the worker refusal are pinned as
	// separate fragments (the quarantine read sits between them in the
	// locked block, so no single contiguous span pins both): here we pin that the current-task
	// read is gated on a LIVE parent, so a non-live parent never reaches it.
	gate := "if (parent_live) {\n" +
		"\t\t\tstruct task_struct *cur = bpf_get_current_task_btf();"
	if !strings.Contains(verdict, squashSpace(gate)) {
		t.Errorf("the worker predicate must gate the current-task read on a LIVE parent; pin missing:\n%s", gate)
	}
	// The worker refusal itself (product build): a LIVE IO_WORKER parent is
	// refused as -4 after the parent handle is closed.
	workerBlock := "if (BPF_CORE_READ(cur, flags) & SE_PF_IO_WORKER) {\n" +
		"\t\t\t\t(void)se_ol_payload_close(&parent);\n" +
		"\t\t\t\treturn -4;\n" +
		"\t\t\t}"
	if !strings.Contains(verdict, squashSpace(workerBlock)) {
		t.Errorf("the -4 worker refusal (product build) must close the parent and return -4; pin missing:\n%s", workerBlock)
	}
	// The LIVE test is `== SE_TASK_LIVE`, never `!= ` something: a quarantined
	// parent (LIVE/QUALIFIED OR SE_TASK_QUARANTINED) must not match.
	if strings.Contains(verdict, squashSpace("parent_live = pstate->flags != SE_TASK_QUALIFIED")) ||
		!strings.Contains(verdict, squashSpace("parent_live = pstate->flags == SE_TASK_LIVE;")) {
		t.Error("the -4 worker predicate's LIVE test must be `== SE_TASK_LIVE`, so a quarantined parent stays in Total")
	}
	// The worker flag's value is pinned too: a wrong value silently switches
	// the path off (the flag never matches) and the old fault comes back.
	// 0x10 is PF_IO_WORKER, verified at the kernel versions named in the
	// source comment.
	if !strings.Contains(verdict, squashSpace("#define SE_PF_IO_WORKER 0x10U")) {
		t.Error("SE_PF_IO_WORKER must be 0x10U; a wrong value turns the worker path off silently")
	}

	// 2. The clone-flag path refuses the same way, in the product build only,
	// and a non-product build keeps it a plain source refusal (-1).
	cloneBranch := "if (clone_flags & (1ULL << 33)) {\n" +
		"\t\t/* A fork that IG does not support. In the publisher build it is\n" +
		"\t\t * counted apart (-4, UNSUPPORTED, outside Total); otherwise a\n" +
		"\t\t * plain source refusal. */\n" +
		"#ifdef ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE\n" +
		"\t\tresult = -4;\n" +
		"#else\n" +
		"\t\tresult = -1;\n" +
		"#endif\n" +
		"\t} else {\n" +
		"\t\tresult = real_owner_child_prepare(&claim, &parent_cookie);\n" +
		"\t}"
	if !strings.Contains(verdict, squashSpace(cloneBranch)) {
		t.Errorf("the -4 clone-flag path (product build) pin missing:\n%s", cloneBranch)
	}

	// 3. Both -4 results map to UNSUPPORTED, outside Total, and the fork is
	// still refused (-1).
	mapping := "if (result == -4) {\n" +
		"\t\tSE_FAIL_CLOSED_RATE(REAL_OWNER_RATE_UNSUPPORTED);\n" +
		"\t\t(void)real_owner_child_release_claim(&claim);\n" +
		"\t\treturn -1;\n" +
		"\t}"
	if !strings.Contains(verdict, squashSpace(mapping)) {
		t.Errorf("the -4 -> UNSUPPORTED mapping pin missing:\n%s", mapping)
	}

	// 4. Order: the worker predicate's refusal stands BEFORE WORK is started
	// (real_owner_child_start_work), so no WORK is charged on the refused
	// fork; and the clone-flag branch decides BEFORE real_owner_child_prepare
	// is called at all. A reordering that charges WORK first fails here.
	workerRefuse := squashSpace("if (BPF_CORE_READ(cur, flags) & SE_PF_IO_WORKER) {\n(void)se_ol_payload_close(&parent);\nreturn -4;")
	startWork := squashSpace("int wr = real_owner_child_start_work(&parent, &ticket);")
	iRefuse, iStart := strings.Index(verdict, workerRefuse), strings.Index(verdict, startWork)
	if iRefuse < 0 || iStart < 0 || iRefuse >= iStart {
		t.Errorf("the worker refusal (-4) must stand before real_owner_child_start_work (refuse %d, start_work %d)", iRefuse, iStart)
	}
	cloneDecide := squashSpace("if (clone_flags & (1ULL << 33)) {")
	prepareCall := squashSpace("result = real_owner_child_prepare(&claim, &parent_cookie);")
	iClone, iPrepare := strings.Index(verdict, cloneDecide), strings.Index(verdict, prepareCall)
	if iClone < 0 || iPrepare < 0 || iClone >= iPrepare {
		t.Errorf("the clone-flag branch must decide before real_owner_child_prepare is called (clone %d, prepare %d)", iClone, iPrepare)
	}

	// The cell number is the one the Go enum and the README pin (16-cell
	// witness): REAL_OWNER_RATE_UNSUPPORTED 15.
	if !strings.Contains(verdict, squashSpace("#define REAL_OWNER_RATE_UNSUPPORTED 15")) {
		t.Error("REAL_OWNER_RATE_UNSUPPORTED must be cell 15")
	}
}

// TestFailClosedQuotaSourcePins pins the BPF source of the
// quota-only-quarantine paths in the child candidate: a fork whose parent is
// quarantined is refused before any WORK is charged, and a quarantine caused
// only by the container's WORK limit is counted apart in QUOTA (cell 14,
// outside Total) rather than in Total. A revert or a reordering fails here, in
// the unit-test job. The set/clear of the mark itself lives in the shared headers and is covered by
// the host C tests (TestSharedOpaqueLocatorReaderCatalogueHostCandidate).
func TestFailClosedQuotaSourcePins(t *testing.T) {
	raw, err := os.ReadFile("bpf/opaque_real_owner_child_candidate.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	verdict := squashSpace(src)

	// 1. The parent's QUARANTINED and QUOTA_HOLD flags are read in the
	// SAME locked section (between semantic_begin and semantic_end), so the two
	// cannot be read across a concurrent change.
	read := "parent_quarantined = 1;\n" +
		"\t\t\t\tparent_quota = (pstate->flags & SE_TASK_QUOTA_HOLD) ?\n" +
		"\t\t\t\t\t\t       1 :\n" +
		"\t\t\t\t\t\t       0;\n" +
		"\t\t\t}\n" +
		"\t\t\tse_op_task_semantic_end(&parent, &pstate);"
	if !strings.Contains(verdict, squashSpace(read)) {
		t.Errorf("the fork path must read QUOTA_HOLD in the same locked section as QUARANTINED, before semantic_end; pin missing:\n%s", read)
	}
	// The refusal: quota -> -5 (QUOTA), real fault -> -1 (SOURCE); the parent
	// handle is closed first, and the mark is only read here, never set.
	refuse := "(void)se_ol_payload_close(&parent);\n" +
		"\t\t\treturn parent_quota ? -5 : -1;"
	if !strings.Contains(verdict, squashSpace(refuse)) {
		t.Errorf("the fork path must refuse a quarantined parent as -5 (quota) / -1 (real); pin missing:\n%s", refuse)
	}
	// Order: the part-1 refusal stands BEFORE WORK is started, so no WORK is
	// charged and no account fault is left behind on the refused fork.
	iRefuse := strings.Index(verdict, squashSpace(refuse))
	iStart := strings.Index(verdict, squashSpace("int wr = real_owner_child_start_work(&parent, &ticket);"))
	if iRefuse < 0 || iStart < 0 || iRefuse >= iStart {
		t.Errorf("the part-1 refusal must stand before real_owner_child_start_work (refuse %d, start_work %d)", iRefuse, iStart)
	}

	// 2. The -5 result maps to QUOTA with the binding-refusal counter, outside
	// Total, and the fork is still refused (-1). Both the child-prepare claim
	// path and the Strict exec-reserve path map the same way.
	mapping := "if (result == -5) {\n" +
		"\t\tSE_FAIL_CLOSED_RATE(REAL_OWNER_RATE_QUOTA);\n" +
		"\t\treal_owner_binding_refused(claim.slot, 1);\n" +
		"\t\t(void)real_owner_child_release_claim(&claim);\n" +
		"\t\treturn -1;\n" +
		"\t}"
	if !strings.Contains(verdict, squashSpace(mapping)) {
		t.Errorf("the -5 -> QUOTA mapping (child-prepare claim) pin missing:\n%s", mapping)
	}
	// 3. The Strict exec reserve splits a refused open: a quota refusal goes to
	// QUOTA (+ binding counter), every other refusal stays an open-parent fault
	// in Total. Collapsing the split sends a quota refusal back into Total.
	split := "if (!opened) {\n" +
		"\t\t\tif (quota) {\n" +
		"\t\t\t\tSE_FAIL_CLOSED_RATE(REAL_OWNER_RATE_QUOTA);\n" +
		"\t\t\t\treal_owner_binding_refused(claim.slot, 1);\n" +
		"\t\t\t} else {\n" +
		"\t\t\t\tSE_FAIL_CLOSED_RATE(REAL_OWNER_RATE_OPEN_PARENT);\n" +
		"\t\t\t}\n" +
		"\t\t}"
	if !strings.Contains(verdict, squashSpace(split)) {
		t.Errorf("the Strict exec-reserve quota/open-parent split pin missing:\n%s", split)
	}

	// 4. The cell number is the one the Go enum and the README pin (16-cell
	// witness): REAL_OWNER_RATE_QUOTA 14, outside Total.
	if !strings.Contains(verdict, squashSpace("#define REAL_OWNER_RATE_QUOTA 14")) {
		t.Error("REAL_OWNER_RATE_QUOTA must be cell 14")
	}
}
