// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0
package fullruntime

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

type sharedHostContext struct {
	operators.GadgetContext
	vars  map[string]any
	image string
}

func (c *sharedHostContext) GetVar(k string) (any, bool) { v, ok := c.vars[k]; return v, ok }
func (c *sharedHostContext) SetVar(k string, v any)      { c.vars[k] = v }
func (c *sharedHostContext) Context() context.Context    { return context.Background() }
func (c *sharedHostContext) ImageName() string           { return c.image }
func TestSharedHostTwoPhaseAdmission(t *testing.T) {
	cfg := SharedNodeConfig{Profile: sharedTestProfile(), ABI3Development: true, Image: "local/shared:abi3-development"}
	bad := cfg
	bad.ABI3Development = false
	if _, err := NewNodeEnforcer(bad); err == nil {
		t.Fatal("default enabled shared host")
	}
	n, err := NewNodeEnforcer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	acquired := false
	if _, err = n.Bind(t.Context(), SharedBindingConfig{CgroupID: 1, Acquire: func(context.Context) (BindingLease, error) { acquired = true; return &sharedTestLease{}, nil }}); err == nil || acquired {
		t.Fatal("binding without trusted init identity")
	}
	gc := &sharedHostContext{vars: map[string]any{sharedNodeKey: n}, image: cfg.Image}
	gc.vars["config"] = viper.New()
	if _, err = New().InstantiateDataOperator(gc, nil); err == nil {
		t.Fatal("unmarked image admitted through real operator")
	}
	metadata := viper.New()
	metadata.Set("annotations.enforce-exec-owner-abi", "3")
	metadata.Set("annotations.enforce-exec-owner-development", true)
	metadata.Set("annotations.enforce-exec-shared-profile", "1")
	gc.vars["config"] = metadata
	if _, err = New().InstantiateDataOperator(gc, nil); err == nil {
		t.Fatal("missing image geometry/maps admitted")
	}
	if err = n.Ready(gc); err == nil {
		t.Fatal("protocol foundation advertised protection")
	}
	if err = n.ReleaseAfterDetach(); err != nil {
		t.Fatal("never-claimed native handle release", err)
	}
}

func TestSharedHostStopDoesNotPretendManagerDetached(t *testing.T) {
	cfg := SharedNodeConfig{Profile: sharedTestProfile(), ABI3Development: true, Image: "local/shared:abi3-development"}
	n, err := NewNodeEnforcer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.host.claimed = true // simulate host ownership without allocating BPF
	if err = n.StopNode(t.Context()); err == nil {
		t.Fatal("host manager detach falsely inferred")
	}
	if n.host.released {
		t.Fatal("released while operator remains claimed")
	}
	if err = n.Start(nil); err == nil {
		t.Fatal("nil context")
	}
	if err = n.Stop(nil); err == nil {
		t.Fatal("nil stop context")
	}
	if err = n.Close(nil); err == nil {
		t.Fatal("nil close context")
	}
}

func TestSharedHostJoinedPanicCleanup(t *testing.T) {
	cfg := SharedNodeConfig{Profile: sharedTestProfile(), ABI3Development: true, Image: "local/shared:abi3-development"}
	n, err := NewNodeEnforcer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gc := &sharedHostContext{vars: map[string]any{}, image: cfg.Image}
	n.host.claimed = true
	n.host.context = gc
	thread, err := startControlThread(func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	n.host.control = &sharedControl{thread: thread}
	if err = thread.do(t.Context(), func() error { panic("command panic") }); err == nil {
		t.Fatal("panic diagnostic lost")
	}
	if err = n.Close(gc); err == nil {
		t.Fatal("sticky panic diagnostic lost")
	}
	select {
	case <-thread.done:
	default:
		t.Fatal("command thread not joined")
	}
	// No BPF resources are allocated in this unit fixture. Manager teardown has
	// no borrowed FDs to close; joined diagnostics must not retain the handle.
	if !n.host.operatorClosed {
		t.Fatal("joined cleanup reported permanently incomplete")
	}
	if err = n.ReleaseAfterDetach(); err != nil {
		t.Fatal("joined failed command prevented release", err)
	}
}

func TestSharedHostBindingRefusalIsNotJoinedCleanup(t *testing.T) {
	n, err := NewNodeEnforcer(SharedNodeConfig{Profile: sharedTestProfile(), ABI3Development: true, Image: "development"})
	if err != nil {
		t.Fatal(err)
	}
	gc := &sharedHostContext{vars: map[string]any{}, image: "development"}
	n.host.context = gc
	n.host.claimed = true
	n.bindings[1] = &BindingSession{node: n, prepared: 1, cgroup: 1}
	if err = n.Close(gc); err == nil || n.host.operatorClosed {
		t.Fatal("active binding drain refusal marked closed")
	}
	if err = n.ReleaseAfterDetach(); err == nil {
		t.Fatal("unjoined cleanup released")
	}
}

func TestSharedHostRejectsImageKeyGeometry(t *testing.T) {
	for _, key := range []string{"images", "image-quota"} {
		for _, value := range []string{"", "0", "3", "4294967296"} {
			t.Run(key+"/"+value, func(t *testing.T) {
				cfg := SharedNodeConfig{Profile: sharedTestProfile(), ABI3Development: true, Image: "local/shared:abi3-development"}
				n, err := NewNodeEnforcer(cfg)
				if err != nil {
					t.Fatal(err)
				}
				gc := &sharedHostContext{vars: map[string]any{}, image: cfg.Image}
				metadata := viper.New()
				metadata.Set("annotations.enforce-exec-owner-abi", "3")
				metadata.Set("annotations.enforce-exec-owner-development", true)
				metadata.Set("annotations.enforce-exec-shared-profile", "1")
				p := cfg.Profile
				for name, count := range map[string]uint64{"inode-facts": p.InodeFacts, "inode-quota": p.PerBinding.InodeFacts, "tasks": p.Tasks, "scratch": p.Scratch, "accepted-uids": p.AcceptedUIDs, "task-quota": p.PerBinding.Tasks, "scratch-quota": p.PerBinding.Scratch, "bindings": p.Bindings, "exit-tombstones": p.exitTombstones(), "slots-256": p.PolicySlots[0], "slots-1024": p.PolicySlots[1], "slots-4096": p.PolicySlots[2], "slots-16384": p.PolicySlots[3], "images": p.Images, "image-quota": p.PerBinding.Images, "verdict-ring": p.verdictRing()} {
					metadata.Set("annotations.enforce-exec-shared-"+name, strconv.FormatUint(count, 10))
				}
				metadata.Set("annotations."+SharedEventABIAnnotation, SharedEventABIVersion)
				metadata.Set("annotations.enforce-exec-shared-"+key, value)
				_, err = instantiateSharedNode(gc, metadata, n)
				if err == nil || !strings.Contains(err.Error(), "shared image geometry mismatch: "+key) {
					t.Fatalf("wrong geometry admission: %v", err)
				}
				if n.host.claimed || n.host.admitted != nil || n.host.ready {
					t.Fatal("invalid image geometry acquired host authority")
				}
			})
		}
	}
}

// The verdict candidate's compile-time guards are part of its fail-closed
// boundary (G025 step 10): the same-bprm continuation has no proved
// pre-dispatch class recovery, the verdict needs staged evaluation and the
// exact reader catalogue, and the source capsule and test-only injectors
// need the guarded verdict and disposable bootstrap. Removing or weakening
// one of these #error blocks must fail CI.
func TestOpaqueRealVerdictCandidateCompileGuards(t *testing.T) {
	raw, err := os.ReadFile("bpf/opaque_real_owner_child_candidate.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, guard := range []string{
		"#if defined(ENFORCE_EXEC_POOL_OPAQUE_REAL_POLICY_VERDICT_CANDIDATE) && \\\n" +
			"    (!defined(ENFORCE_EXEC_POOL_OPAQUE_REAL_STAGE_BEGIN_DIAGNOSTIC) || \\\n" +
			"     !defined(ENFORCE_EXEC_POOL_OPAQUE_REAL_RULE_WINDOW_DIAGNOSTIC) || \\\n" +
			"     !defined(ENFORCE_EXEC_POOL_OPAQUE_WORK_READER_CATALOGUE_CANDIDATE))\n" +
			"#error \"real-policy verdict requires staged evaluation and exact reader catalogue\"\n#endif\n",
		"#ifdef ENFORCE_EXEC_POOL_OPAQUE_SOURCE_CAPSULE_CANDIDATE\n" +
			"#ifndef ENFORCE_EXEC_POOL_OPAQUE_REAL_POLICY_VERDICT_CANDIDATE\n" +
			"#error \"source capsule admission requires the real-policy verdict candidate\"\n#endif\n",
		// Lead decision (b): the product requires the synchronous WORK return.
		"#ifndef ENFORCE_EXEC_POOL_OPAQUE_WORK_SYNC_RETURN_CANDIDATE\n" +
			"#error \"the product object requires the synchronous WORK return\"\n#endif\n",
		// G019 gap 4 (review H1): the interpreter continuation needs the
		// verdict, the capsule's frozen class and the final failure frames,
		// and is part of every product object.
		"#if defined(ENFORCE_EXEC_POOL_OPAQUE_INTERP_CONTINUATION_CANDIDATE) && \\\n" +
			"    (!defined(ENFORCE_EXEC_POOL_OPAQUE_REAL_POLICY_VERDICT_CANDIDATE) || \\\n" +
			"     !defined(ENFORCE_EXEC_POOL_OPAQUE_SOURCE_CAPSULE_CANDIDATE) || \\\n" +
			"     !defined(ENFORCE_EXEC_POOL_OPAQUE_FAILURE_FINAL_RETURN_PROBE) || \\\n" +
			"     !defined(ENFORCE_EXEC_POOL_OPAQUE_READER_BEGIN_PROBE))\n" +
			"#error \"interpreter continuation requires the real-policy verdict, the source capsule and the final failed-exec frames\"\n#endif\n",
		"#if defined(ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE) && \\\n" +
			"    !defined(ENFORCE_EXEC_POOL_OPAQUE_INTERP_CONTINUATION_CANDIDATE)\n" +
			"#error \"the product publisher requires the interpreter continuation\"\n#endif\n",
		// G025 batch D: the fail-closed rate witness rides only the
		// guarded verdict, and the quota profile stays an exact per-binding
		// partition within the measured stack range.
		"#ifdef ENFORCE_EXEC_POOL_OPAQUE_FAIL_CLOSED_RATE_CANDIDATE\n" +
			"#ifndef ENFORCE_EXEC_POOL_OPAQUE_REAL_POLICY_VERDICT_CANDIDATE\n" +
			"#error \"fail-closed rate witness requires the real-policy verdict candidate\"\n#endif\n",
		"_Static_assert((__u64)SE_PROFILE_BINDINGS * SE_PROFILE_TASK_QUOTA ==\n" +
			"\t\t       SE_PROFILE_TASKS &&\n" +
			"\t       (__u64)SE_PROFILE_BINDINGS * SE_PROFILE_SCRATCH_QUOTA ==\n" +
			"\t\t       SE_PROFILE_SCRATCH,\n",
		// U1: TASK quota 1..256, or exactly 512 (the thread-sized profile,
		// measured with the looped bitmap count below).
		"_Static_assert(((SE_PROFILE_TASK_QUOTA >= 1 && SE_PROFILE_TASK_QUOTA <= 256) ||\n" +
			"\t\tSE_PROFILE_TASK_QUOTA == 512) &&\n" +
			"\t\tSE_PROFILE_SCRATCH_QUOTA >= 1 && SE_PROFILE_SCRATCH_QUOTA <= 32,\n",
		// A non-power-of-two WORK quota puts the fork source at 528 bytes.
		"_Static_assert((SE_PROFILE_SCRATCH_QUOTA & (SE_PROFILE_SCRATCH_QUOTA - 1)) == 0,\n" +
			"\t       \"verdict WORK quota must be a power of two (1..32)\");\n",
		"_Static_assert(SE_PROFILE_WORK_RETRIES >= 1 &&\n" +
			"\t       SE_PROFILE_WORK_RETRIES <= SE_PROFILE_SCRATCH_QUOTA &&\n" +
			"\t       SE_PROFILE_WORK_RETRIES <= 16,\n",
		// G025 final: the physical-reuse directory withdrawal is a
		// correctness fix of every build of the final-free program, never
		// gated by the rate witness or any other option.
		"#ifndef SE_OF_WITHDRAW_DIRECTORY\n" +
			"#error \"real-map final-free requires the physical-reuse directory withdrawal\"\n#endif\n",
		"#ifndef SE_OP_INSERT_RETRY\n" +
			"#error \"real-map birth requires the physical-reuse single insert retry\"\n#endif\n",
		"\t\t(void)se_of_complete_native_unheld(&lease, physical);\n" +
			"\t\t/* Withdraw the directory entry before this address can be reused\n" +
			"\t\t * (full/shared_pool_opaque_final_free_candidate.h). Any refusal\n" +
			"\t\t * leaves the reaper's ordinary withdrawal as the fallback. */\n" +
			"\t\tint withdrawn = 0;\n" +
			"#ifdef ENFORCE_EXEC_POOL_OPAQUE_READER_LIFECYCLE_PROBE\n" +
			"\t\t/* Mirror se_or_task_terminal_guard: a receipt left at this key\n" +
			"\t\t * keeps the key for its consumer; only the reaper retires it. */\n" +
			"\t\tif (!bpf_map_lookup_elem(&se_exec_terminal_receipts,\n" +
			"\t\t\t\t\t &receipt_key))\n" +
			"#endif\n" +
			"\t\t\twithdrawn = se_of_withdraw_directory(&lease, physical) ==\n" +
			"\t\t\t\t    SE_OL_OK;\n" +
			"\t\tint released = se_of_release(&lease, physical) == SE_OL_OK;\n",
		// G019 M0: first-exec qualification is built with the verdict
		// candidate, not only under the successful-birth diagnostic, and
		// both first-use callers still propagate a qualification fault.
		"#if defined(ENFORCE_EXEC_POOL_OPAQUE_REAL_POLICY_VERDICT_CANDIDATE) || \\\n" +
			"    defined(ENFORCE_EXEC_POOL_OPAQUE_SUCCESSFUL_BIRTH_DIAGNOSTIC)\n" +
			"#define SE_REAL_OWNER_BIRTH_QUALIFY 1\n#endif\n#ifdef SE_REAL_OWNER_BIRTH_QUALIFY\n",
		"#ifdef SE_REAL_OWNER_BIRTH_QUALIFY\n\tbirth_fault =\n\t\treal_owner_birth_qualify(\n" +
			"\t\t\t(struct task_struct *)bpf_get_current_task_btf()) < 0;\n#endif\n",
		"#ifdef SE_REAL_OWNER_BIRTH_QUALIFY\n\tif (real_owner_image_configured() &&\n" +
			"\t    SE_FC_QUALIFY_FAULT(real_owner_birth_qualify(\n\t\t    (struct task_struct *)bpf_get_current_task_btf())))\n" +
			"\t\tterminal_fault = 2;\n#endif\n",
		// The fail-closed fault points compile to the product expressions
		// (no fault, qualify < 0).
		"#define SE_FC_PENDING_SKIP(physical) 0\n#define SE_FC_OPEN_PARENT_FAULT() 0\n" +
			"#define SE_FC_QUALIFY_FAULT(qualified) ((qualified) < 0)\n",
		"if (SE_FC_OPEN_PARENT_FAULT() ||\n\t    real_owner_child_open_parent(&parent) != SE_OL_OK) {\n" +
			"\t\tSE_EXEC_EXCLUSION_WITNESS(2);\n",
		"if (receipt && !SE_FC_PENDING_SKIP(key) &&\n\t    real_owner_terminal_transition(\n",
		// The exec open-parent, exec and birth admission fault points are no
		// fault.
		"#define SE_FC_EXEC_OPEN_PARENT_FAULT(key) 0\n#define SE_FC_EXEC_ADMISSION_FAULT(later) 0\n" +
			"#define SE_FC_BIRTH_ADMISSION_FAULT() 0\n#define SE_FC_TARGET_ADMISSION_FAULT() 0\n" +
			"#define SE_FC_READER_BEGIN_FAULT() 0\n",
		"good = !SE_FC_EXEC_OPEN_PARENT_FAULT(key) &&\n\t\t       real_owner_child_open_parent(&owner) == SE_OL_OK;\n",
		// G020 carryover: the target re-admission and reader-not-begun
		// injectors (every[3], every[4]) take the product's own paths.
		"if (admission == SE_ROUTE_OWNED && SE_FC_TARGET_ADMISSION_FAULT()) {\n" +
			"\t\t(void)real_owner_child_release_claim(&claim);\n",
		"int opened = !SE_FC_READER_BEGIN_FAULT() &&\n\t\t\t     real_owner_reader_open_exact(&owner, &claim, bprm,\n",
		"(frozen_class != claim.execution_class ||\n\t     SE_FC_EXEC_ADMISSION_FAULT(later))) {\n",
		"if (admission == SE_ROUTE_OWNED && SE_FC_BIRTH_ADMISSION_FAULT()) {\n" +
			"\t\t(void)real_owner_child_release_claim(&claim);\n",
		// G019 section 8: the product object needs the product reaper.
		"#ifndef ENFORCE_EXEC_POOL_OPAQUE_REAP_EVENTS_CANDIDATE\n" +
			"#error \"product object needs the product reaper\"\n#endif\n",
		// Review S1: the product reap command has the held-lease witness
		// (credit at exit).
		"#ifndef ENFORCE_EXEC_POOL_OPAQUE_EXIT_CREDIT_CANDIDATE\n" +
			"#error \"product reap events require credit at exit (the held-lease witness)\"\n#endif\n",
		// The reaper visit helpers (and the credit-at-exit pre-visit) serve
		// the product reap command.
		"#ifdef ENFORCE_EXEC_POOL_OPAQUE_REAP_EVENTS_CANDIDATE\n" +
			"#ifdef ENFORCE_EXEC_POOL_OPAQUE_EXIT_CREDIT_CANDIDATE\n",
		// TERMINAL_RACE gates only the retain tail-call target.
		"#ifdef ENFORCE_EXEC_POOL_OPAQUE_TERMINAL_RACE_DIAGNOSTIC\n" +
			"/* Leave the exact source-issued reader/receipt to the real terminal producer.",
	} {
		if strings.Count(squashSpace(source), squashSpace(guard)) != 1 {
			t.Errorf("verdict candidate compile guard missing or changed:\n%s", guard)
		}
	}
	// Every TC (TEST_RUN classifier) entrypoint of the candidate source is
	// pinned with the option that keeps it out of the product object
	// (build-g19pkg.sh checks the built product object has none): a new
	// one fails here until it is classified.
	tcEntrypoints := map[string]string{
		"opaque_real_owner_alt_request_probe": "!REAL_POLICY_VERDICT_CANDIDATE",
	}
	found := map[string]string{}
	for _, m := range regexp.MustCompile(`SEC\("tc"\)\s*int (\w+)\(`).FindAllStringSubmatch(source, -1) {
		found[m[1]] = tcEntrypoints[m[1]]
	}
	if fmt.Sprint(found) != fmt.Sprint(tcEntrypoints) {
		t.Errorf("TC entrypoints %v, pinned %v", slices.Sorted(maps.Keys(found)), slices.Sorted(maps.Keys(tcEntrypoints)))
	}
	// TERMINAL_RACE gates only the retain target.
	if n := strings.Count(source, "#ifdef ENFORCE_EXEC_POOL_OPAQUE_TERMINAL_RACE_DIAGNOSTIC\n"); n != 1 {
		t.Errorf("%d #ifdef ENFORCE_EXEC_POOL_OPAQUE_TERMINAL_RACE_DIAGNOSTIC blocks, want 1 (the retain target)", n)
	}
	if n := strings.Count(source, "defined(ENFORCE_EXEC_POOL_OPAQUE_TERMINAL_RACE_DIAGNOSTIC)"); n != 0 {
		t.Errorf("%d defined(...TERMINAL_RACE_DIAGNOSTIC) conditions, want 0", n)
	}
	// The WORK charge diagnostic hooks are empty unless a test build
	// defines them, and the locked copy sits inside the account lock right
	// after the charge (the high-water is exact, not a racy re-read).
	raw, err = os.ReadFile("../full/shared_pool_opaque_work_candidate.h")
	if err != nil {
		t.Fatal(err)
	}
	for _, pin := range []string{
		"#ifndef SE_OWK_CHARGED\n#define SE_OWK_CHARGED_DECL\n#define SE_OWK_CHARGED_LOCKED(used) ((void)0)\n#define SE_OWK_CHARGED(slot) ((void)0)\n#endif\n",
		"\tSE_OWK_CHARGED_DECL;\n\tbpf_spin_lock(&account->lock);\n",
		"\t\taccount->bits |= bit;\n\t\taccount->used++;\n\t\tSE_OWK_CHARGED_LOCKED(account->used);\n",
		"\t\t\treturn SE_OL_CORRUPT;\n\t\treturn result;\n\t}\n\tSE_OWK_CHARGED(slot);\n",
	} {
		if strings.Count(squashSpace(string(raw)), squashSpace(pin)) != 1 {
			t.Errorf("WORK charge diagnostic hook missing or changed:\n%s", pin)
		}
	}
	// The reaper visit header is built by the recovered candidate and by
	// the product reap command (reap events), never by anything else.
	raw, err = os.ReadFile("../full/shared_pool_opaque_reaper_visit_candidate.h")
	if err != nil {
		t.Fatal(err)
	}
	if pin := "#if !defined(ENFORCE_EXEC_POOL_OPAQUE_LOCATOR_CANDIDATE) || \\\n" +
		"\t(!defined(ENFORCE_EXEC_SHARED_RECOVERY) && \\\n" +
		"\t !defined(ENFORCE_EXEC_POOL_OPAQUE_REAP_EVENTS_CANDIDATE))\n" +
		"#error \"opaque reaper visitors require the recovered or reap-events candidate\"\n#endif\n"; strings.Count(squashSpace(string(raw)), squashSpace(pin)) != 1 {
		t.Errorf("reaper visit header guard missing or changed:\n%s", pin)
	}
	// The withdrawal and its marker are defined unconditionally in the
	// final-free header (only its LOCATOR_CANDIDATE file guard applies).
	raw, err = os.ReadFile("../full/shared_pool_opaque_final_free_candidate.h")
	if err != nil {
		t.Fatal(err)
	}
	header := string(raw)
	marker := "#include \"shared_pool_opaque_writer_candidate.h\"\n/* Physical-reuse fix (G025 batch F)."
	withdraw := "#define SE_OF_WITHDRAW_DIRECTORY 1\nstatic inline int se_of_withdraw_directory(struct se_of_lease *lease,\n"
	if strings.Count(squashSpace(header), squashSpace(marker)) != 1 || strings.Count(squashSpace(header), squashSpace(withdraw)) != 1 {
		t.Error("final-free header lost the unconditional physical-reuse directory withdrawal")
	}
	// The single insert retry (and its non-aborting STALE return) is
	// unconditional in the birth header.
	raw, err = os.ReadFile("../full/shared_pool_opaque_birth_candidate.h")
	if err != nil {
		t.Fatal(err)
	}
	birth := string(raw)
	for _, pin := range []string{
		"#define SE_OP_INSERT_RETRY 1\nstatic __attribute__((noinline)) int se_op_replace_charged_child(",
		"\t\tif (status == SE_OL_STALE)\n\t\t\treturn -1;\n",
		"\tif (status == SE_OL_CONTENDED) {\n\t\tstatus = se_op_replace_charged_child(reservation, opaque_key,\n\t\t\tarchive);\n\t\tif (status != -1)\n\t\t\treturn status;\n\t\tstatus = se_ow_insert_zero(reservation->meta,\n",
	} {
		if strings.Count(squashSpace(birth), squashSpace(pin)) != 1 {
			t.Errorf("birth header lost the unconditional physical-reuse insert retry:\n%s", pin)
		}
	}
	if strings.Contains(birth, "FAIL_CLOSED_RATE_CANDIDATE") {
		t.Error("birth header gates behaviour on the fail-closed rate witness again")
	}
	var conditionals []string
	for _, line := range strings.Split(header, "\n") {
		if strings.HasPrefix(line, "#if") {
			conditionals = append(conditionals, line)
		}
	}
	if want := []string{
		"#ifndef ENFORCE_EXEC_SHARED_POOL_OPAQUE_FINAL_FREE_CANDIDATE_H",
		"#ifndef ENFORCE_EXEC_POOL_OPAQUE_LOCATOR_CANDIDATE",
	}; !slices.Equal(conditionals, want) {
		t.Errorf("final-free header conditionals %q, want only %q: the withdrawal must not depend on any option", conditionals, want)
	}
	// SE_OC_WORD (se_oc_word) clamps the word index to the last bitmap
	// word for the verifier only; a caller still owes local < SE_OC_QUOTA,
	// so the documented precondition must stay next to the macro.
	raw, err = os.ReadFile("../full/shared_pool_opaque_charge_candidate.h")
	if err != nil {
		t.Fatal(err)
	}
	precondition := "/* Bitmap word of a slot-local TASK index.\n * Precondition: local < SE_OC_QUOTA."
	if strings.Count(squashSpace(string(raw)), squashSpace(precondition)) != 1 {
		t.Error("charge header lost the SE_OC_WORD precondition (local < SE_OC_QUOTA)")
	}
	// U1: above 4 words (TASK quota 512) the bitmap count stays a loop, or
	// the fork source and the task_alloc target exceed 512 bytes.
	if pin := "#if SE_OC_WORDS > 4\n#pragma clang loop unroll(disable)\n#endif\n\tfor (__u32 i = 0; i < SE_OC_WORDS; i++) {"; strings.Count(squashSpace(string(raw)), squashSpace(pin)) != 1 {
		t.Error("charge header lost the looped bitmap count above 4 words (TASK quota 512 stack)")
	}
}

// squashSpace removes all whitespace, so the compile guard pins survive
// clang-format re-wrapping and re-indentation while still failing when a
// guard, call or condition is removed or changed.
// TestProductSourceHasNoDiagnosticTwins: build-product.sh is the only build
// of the product source, so it carries no switch of a diagnostic or test
// build that the product never defines.
func TestProductSourceHasNoDiagnosticTwins(t *testing.T) {
	switches := regexp.MustCompile(`\b(SE_PRODUCT_NO_TEST_RUN|SE_PRODUCT_DIAGNOSTIC_TWIN|SE_PRODUCT_NO_POOL_REAPER|` +
		`SE_TERMINAL_RACE_RENDEZVOUS|SE_TERMINAL_RACE_NO_SPIN|SE_FC_EXIT_INJECTOR|SE_OWK_SYNC_STRAIGHT_LINE|` +
		`SE_TEST_[A-Z_]+_ENTRIES|ENFORCE_EXEC_SHARED_RECOVERY|` +
		`ENFORCE_EXEC_D1_(PRECLASS_FAULT|SKIP_EXIT|UNRESOLVED_KSYM)_DIAGNOSTIC|` +
		`ENFORCE_EXEC_POOL_OPAQUE_(REAL_RECOVERY_CANDIDATE|PRCTL_ARM_CANDIDATE|PASS_FACTS_WITNESS|` +
		`(ABORT_INJECTOR|ADVANCE|BIRTH_CLOSE_FAULT|BIRTH_PARK_SPIN|BIRTH_RELEASE_FAULT|CAPSULE_UNCOVERED|` +
		`DEFERRED_STORAGE_WITNESS|FAIL_CLOSED_INJECTOR|FAIL_CLOSED_INJECTOR_EXT|INITIAL_TASK|INTERP_STALE_RESUME|` +
		`PENDING_RECEIPT|POLICY_TASK_CLOSE_FAULT|POST_PUBLISH_CLOSE_FAULT|POST_PUBLISH_TASK_CLOSE_FAULT|` +
		`PUBLISH_FAULT|REAL_LIVE_BOOTSTRAP|RECOVERED_INITIAL_TASK|RELOAD|ROUTE_MIGRATION|SAME_BPRM_CONTINUE|` +
		`SOURCE_TERMINAL_DRAIN|VERDICT_SUSPEND_FAULT|WORK_DECISION_WITNESS|WORK_FAULT_SITE|WORK_HIGH_WATER)_DIAGNOSTIC))\b`)
	for _, name := range []string{
		"bpf/opaque_real_owner_child_candidate.bpf.c",
		"bpf/opaque_real_owner_product_publisher.h",
		"bpf/opaque_real_owner_product_image.h",
	} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if found := switches.FindAllString(string(raw), -1); len(found) > 0 {
			t.Errorf("%s names diagnostic switches %v", name, slices.Compact(slices.Sorted(slices.Values(found))))
		}
	}
}

func squashSpace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// TestCheckSharedPossibleCPUs: a host with more possible CPUs than the
// profile allows, or than the hard limit of 64, is refused as
// ErrSharedNativeUnavailable with both counts in the message.
func TestCheckSharedPossibleCPUs(t *testing.T) {
	profile := sharedProductImageProfile(128, 32)
	for _, cpus := range []int{1, 2, 64} {
		if err := checkSharedPossibleCPUs(cpus, profile); err != nil {
			t.Fatalf("%d CPUs: %v", cpus, err)
		}
	}
	small := profile
	small.PossibleCPUs = 8
	for _, c := range []struct {
		cpus    int
		profile SharedProfile
	}{{0, profile}, {65, profile}, {96, profile}, {192, profile}, {9, small}} {
		err := checkSharedPossibleCPUs(c.cpus, c.profile)
		if !errors.Is(err, ErrSharedNativeUnavailable) || !strings.Contains(err.Error(), fmt.Sprintf("CPUs %d exceed", c.cpus)) || !strings.Contains(err.Error(), fmt.Sprintf("limit %d,", c.profile.PossibleCPUs)) {
			t.Fatalf("%d CPUs (limit %d): %v", c.cpus, c.profile.PossibleCPUs, err)
		}
	}
}

// An image annotated with an owner ABI but no shared node and no shared
// profile is refused, never loaded as an ordinary gadget; an image without
// enforce_exec annotations gets no instance.
func TestSharedOperatorRefusesOwnerImageWithoutNode(t *testing.T) {
	gc := &sharedHostContext{vars: map[string]any{}, image: "local/owner:legacy"}
	metadata := viper.New()
	metadata.Set("annotations.enforce-exec-owner-abi", "2")
	gc.vars["config"] = metadata
	if inst, err := New().InstantiateDataOperator(gc, nil); err == nil || inst != nil {
		t.Fatalf("owner image without a shared node: instance %v, err %v", inst, err)
	}
	gc.vars["config"] = viper.New()
	if inst, err := New().InstantiateDataOperator(gc, nil); err != nil || inst != nil {
		t.Fatalf("plain gadget: instance %v, err %v", inst, err)
	}
}
