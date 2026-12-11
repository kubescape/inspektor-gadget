// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestK3Contract drives full/shared_k3.h (live mode switch K3) on the host,
// at -O0 and -O2: the admission's taint events (ENTRY, a tracked and an
// untracked Audit fault, the sticky fallback, a class flip between the
// fault decision and the bump), the class re-check of the mapping gate and
// the unevaluated birth (a publish between the early refuse and the
// re-check), and the Audit -> Strict commit check.
func TestK3Contract(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal(err)
	}
	scenarios := []string{"recheck", "admission-entry", "admission-fault-tracked",
		"admission-fault-untracked", "admission-fault-fallback", "admission-fault-flip",
		"mapping-gate-publish-between", "mapping-gate-fault", "unevaluated-birth", "commit-check"}
	for _, optimization := range []string{"-O0", "-O2"} {
		t.Run(optimization, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "k3")
			args := []string{
				"-std=gnu11", optimization, "-Wall", "-Wextra", "-Werror",
				"-iquote", "../full", "testdata/k3_contract.c", "-o", binary,
			}
			if out, err := exec.CommandContext(t.Context(), cc, args...).CombinedOutput(); err != nil {
				t.Fatalf("compile K3 fixture: %v\n%s", err, out)
			}
			for _, scenario := range scenarios {
				t.Run(scenario, func(t *testing.T) {
					out, err := exec.CommandContext(t.Context(), binary, scenario).CombinedOutput()
					if err != nil {
						t.Fatalf("K3 contract: %v\n%s", err, out)
					}
					if !strings.Contains(string(out), scenario+": PASS") {
						t.Fatalf("scenario did not run: %q", out)
					}
				})
			}
		})
	}
}

// TestK3SourcePins pins the product call sites of the K3 helpers that
// TestK3Contract drives: each taint event calls its helper under the route
// lock, the commit checks the cell, and the census is a read-only command.
func TestK3SourcePins(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return squashSpace(string(raw))
	}
	verdict := read("bpf/opaque_real_owner_child_candidate.bpf.c")
	product := read("bpf/opaque_real_owner_product_publisher.h")
	gate := read("../full/shared_exec_map.h")
	completion := read("../full/shared_pool_opaque_exec_work_completion_candidate.h")
	inherit := read("../full/shared_pool_opaque_inherit_candidate.h")
	for name, pin := range map[string]struct {
		src, text string
		n         int
	}{
		"admission calls the helper under the route lock":    {verdict, "bpf_spin_lock(&a->lock);\n\tint same = a->incarnation == incarnation && incarnation &&\n\t\t   a->phase == SE_ROUTE_ACTIVE;\n\tint deny = se_k3_admission_locked(k3, r == SE_ROUTE_OWNED, tracked,\n\t\t\t\t\t  marked, same, a->execution_class);\n\tbpf_spin_unlock(&a->lock);\n\treturn deny ? SE_ROUTE_STRICT_FAULT : r;", 1},
		"admission runs on a fault and an owned Audit claim": {verdict, "if (r == SE_ROUTE_AUDIT_FAULT ||\n\t    (r == SE_ROUTE_OWNED && claim->execution_class == 1))", 1},
		"unevaluated birth re-checks and bumps":              {verdict, "int d = se_k3_audit_recheck(live, live, a->execution_class, 1);\n\tif (d == SE_K3_AUDIT)\n\t\tse_k3_taint_locked(k3);\n\tbpf_spin_unlock(&a->lock);\n\treturn d == SE_K3_DENY;", 1},
		"target denies an unevaluated Strict birth":          {verdict, "if (SE_SETTLE_RESULT(result) && real_owner_k3_unevaluated_birth()) {", 1},
		"root barrier Audit is sticky":                       {verdict, "operation Strict refuses: sticky history (shared_k3.h). */\n\t\tse_k3_sticky_locked(k3);", 1},
		"frozen Audit under Strict is sticky":                {verdict, "#define SE_CAP_K3_FROZEN_AUDIT_UNDER_STRICT_LOCKED(a, k3) \\\n\tse_k3_sticky_locked(k3)", 1},
		"mapping gate re-checks and bumps":                   {gate, "int r = se_k3_audit_recheck(live && a->incarnation == incarnation, live,\n\t\t\t\t    a->execution_class, final);\n\tif (r == SE_K3_AUDIT)\n\t\tse_k3_sticky_locked(k3);", 1},
		"mapping gate faults never deny":                     {gate, "if (!c)\n\t\treturn se_k3_gate_fault(final);", 1},
		"mapping gate bad slot never denies":                 {gate, "if (slot >= SE_ROUTE_CAPACITY)\n\t\treturn se_k3_gate_fault(final);", 1},
		"mapping gate missing anchor never denies":           {gate, "if (!a)\n\t\treturn se_k3_gate_fault(final);", 1},
		"mapping gate refuse uses the re-check":              {gate, "int k3 = em_k3_would_deny(c, final);", 1},
		"terminal taints under the route lock":               {completion, "if (taint)\n\t\tse_k3_taint_locked(k3);", 1},
		"child inherits the parent's word":                   {inherit, "born->k3_taint = SE_K3_TASK_TAINTED;", 1},
		"commit checks the cell":                             {product, "return se_k3_tainted_locked(k3, route->incarnation, r->taint_sequence);", 1},
		"first publication resets the cell":                  {product, "se_k3_reset_locked(k3, route->incarnation);", 1},
		"census command":                                     {product, "SEC(\"syscall.s\")\nint opaque_real_route_census(struct opaque_real_route_census_request *r)", 1},
	} {
		if strings.Count(pin.src, squashSpace(pin.text)) != pin.n {
			t.Errorf("K3 pin %q missing or duplicated", name)
		}
	}
}
