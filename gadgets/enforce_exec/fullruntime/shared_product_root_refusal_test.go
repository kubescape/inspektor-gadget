// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
)

// TestProductPublisherRootRefusal: a finish refused for the init's root
// (adopt state unrooted 1: not its mount namespace's root; 2: unprovable)
// is AdoptionRootRefused, ahead of every other finish reason (the root rule
// runs after the task counts, so its refusal carries clean counts), and
// takes the ordinary failure path (quarantine, then release).
func TestProductPublisherRootRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		detail sharedFinishDetail
		class  uint32
		reason string
	}{
		{"chrooted strict", sharedFinishDetail{Iterated: 2, Adopted: 2, Unrooted: 1}, 2, AdoptionRootRefused},
		{"chrooted audit", sharedFinishDetail{Iterated: 2, Adopted: 2, Unrooted: 1}, 1, AdoptionRootRefused},
		{"unprovable", sharedFinishDetail{Iterated: 2, Adopted: 2, Unrooted: 2}, 2, AdoptionRootRefused},
		// A stale clone fault in the same run: the root reason still wins.
		{"with adopting faults", sharedFinishDetail{Iterated: 2, Adopted: 2, AdoptingFaults: 1, Unrooted: 1}, 2, AdoptionRootRefused},
		// The user namespace rule (finish: userns 1 foreign, 2 unprovable).
		{"userns strict", sharedFinishDetail{Iterated: 2, Adopted: 2, UserNS: 1}, 2, AdoptionUserNamespaceNotHost},
		{"userns audit", sharedFinishDetail{Iterated: 2, Adopted: 2, UserNS: 1}, 1, AdoptionUserNamespaceNotHost},
		{"userns unprovable", sharedFinishDetail{Iterated: 2, Adopted: 2, UserNS: 2}, 2, AdoptionUserNamespaceNotHost},
		{"userns with adopting faults", sharedFinishDetail{Iterated: 2, Adopted: 2, AdoptingFaults: 1, UserNS: 1}, 1, AdoptionUserNamespaceNotHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &sharedFakeCommander{finishCode: sharedProductRefused, finishDetail: tc.detail}
			threads := &sharedFakeThreads{tids: []uint32{7, 9}}
			p, _ := newTestProductPublisher(cmd, threads)
			_, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: tc.class, Fallback: 2, Rules: 1}, true, sharedTestInit)
			threads.set(nil, true)
			var refused *ErrSharedAdoptionRefused
			if !errors.As(err, &refused) || refused.Reason != tc.reason || refused.Audit != (tc.class == 1) {
				t.Fatalf("refusal %v, want %s", err, tc.reason)
			}
			if _, counts := p.adoptionReport(); counts[tc.reason] != 1 || len(counts) != 1 {
				t.Fatalf("counts %v, want one %s", counts, tc.reason)
			}
			waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			if log := strings.Join(cmd.log(), ","); !strings.Contains(log, "quarantine") || !strings.HasSuffix(log, "withdraw,recycle") {
				t.Fatalf("failure path %s", log)
			}
		})
	}
}

// TestSharedProductAdoptStateUnrooted: the adopt state's unrooted word
// (offset 120 of the 128-byte struct) reaches the finish detail.
func TestSharedProductAdoptStateUnrooted(t *testing.T) {
	raw := make([]byte, sharedProductAdoptStateBytes)
	binary.LittleEndian.PutUint32(raw[12:], 2) // adopted
	binary.LittleEndian.PutUint32(raw[16:], 2) // iterated
	binary.LittleEndian.PutUint32(raw[120:], 1)
	binary.LittleEndian.PutUint32(raw[124:], 2)
	st, err := decodeSharedProductAdoptState(raw)
	if err != nil || st.Unrooted != 1 || st.UserNS != 2 {
		t.Fatalf("adopt state %+v %v, want unrooted 1, userns 2", st, err)
	}
	if d := sharedFinishDetailOf(st, sharedProductRoute{}); d.Unrooted != 1 || d.UserNS != 2 || d.Iterated != 2 || d.Adopted != 2 {
		t.Fatalf("finish detail %+v", d)
	}
	if _, err := decodeSharedProductAdoptState(raw[:120]); err == nil {
		t.Fatal("the 120-byte pre-root-rule adopt state decoded")
	}
}

// TestProductCommanderRootMismatches: the binding status's root mismatch
// count is read from se_binding_roots only for the binding scope the record
// names (a recycled slot's stale record is no count), and never without the
// map.
func TestProductCommanderRootMismatches(t *testing.T) {
	record := func(scope, mismatches, rtask, rwork uint64) []byte {
		b := make([]byte, sharedProductBindingRootBytes)
		binary.LittleEndian.PutUint64(b[0:], scope)
		binary.LittleEndian.PutUint64(b[16:], 4242) // root_ino
		binary.LittleEndian.PutUint64(b[40:], mismatches)
		binary.LittleEndian.PutUint64(b[48:], rtask)
		binary.LittleEndian.PutUint64(b[56:], rwork)
		binary.LittleEndian.PutUint64(b[64:], rtask/2) // stalled_task
		binary.LittleEndian.PutUint64(b[72:], rwork/2) // stalled_work
		return b
	}
	roots := &sharedFakeBytesMap{}
	roots.set(3, record(0x77, 5, 11, 22))
	roots.set(4, record(0x78, 9, 33, 44))
	roots.set(5, record(0x79, 1, 0, 0)[:40])
	roots.set(7, record(0x7b, 1, 11, 22)[:48]) // pre-refusal-count layout
	roots.set(8, record(0x7c, 1, 11, 22)[:64]) // pre-stall-count layout
	c := &productCommander{}
	if _, ok := c.rootMismatches(3, 0x77); ok {
		t.Fatal("counted without the roots map")
	}
	if _, known := c.bindingCounts(3, 0x77); known {
		t.Fatal("refusals known without the roots map")
	}
	c.roots = roots
	if n, ok := c.rootMismatches(3, 0x77); !ok || n != 5 {
		t.Fatalf("slot 3: %d %v, want 5", n, ok)
	}
	if n, known := c.bindingCounts(3, 0x77); !known || n.RefusedTask != 11 || n.RefusedWork != 22 || n.StalledTask != 5 || n.StalledWork != 11 {
		t.Fatalf("slot 3 counts: %+v %v, want 11/22 stalled 5/11", n, known)
	}
	if _, known := c.bindingCounts(4, 0x77); known {
		t.Fatal("slot 4's counts of another scope counted")
	}
	if _, known := c.bindingCounts(8, 0x7c); known {
		t.Fatal("a 64-byte record (pre-stall-count layout) decoded")
	}
	if _, ok := c.rootMismatches(4, 0x77); ok {
		t.Fatal("slot 4's record of another scope counted")
	}
	if _, known := c.bindingCounts(3, 0); known {
		t.Fatal("scope 0 refusals counted")
	}
	if _, ok := c.rootMismatches(5, 0x79); ok {
		t.Fatal("a 40-byte record (pre-count layout) decoded")
	}
	if _, known := c.bindingCounts(7, 0x7b); known {
		t.Fatal("a 48-byte record (pre-refusal-count layout) decoded")
	}
	if _, ok := c.rootMismatches(6, 0x7a); ok {
		t.Fatal("a missing slot counted")
	}
	p := newProductRoutePublisher(c, nil)
	defer p.Close()
	if n, ok := p.rootMismatches(3, 0x77); !ok || n != 5 {
		t.Fatalf("publisher: %d %v, want 5", n, ok)
	}
	if n, known := p.bindingCounts(3, 0x77); !known || n.RefusedTask != 11 || n.StalledWork != 11 {
		t.Fatalf("publisher counts: %+v %v, want refused task 11, stalled work 11", n, known)
	}
	// A torn read (more stalled than refused) is unknown, never counted.
	torn := record(0x7d, 1, 1, 1)
	binary.LittleEndian.PutUint64(torn[64:], 2) // stalled_task 2 > refused_task 1
	roots.set(9, torn)
	if _, known := c.bindingCounts(9, 0x7d); known {
		t.Fatal("stalled_task above refused_task counted")
	}
	torn = record(0x7e, 1, 1, 1)
	binary.LittleEndian.PutUint64(torn[72:], 2) // stalled_work 2 > refused_work 1
	roots.set(10, torn)
	if _, known := c.bindingCounts(10, 0x7e); known {
		t.Fatal("stalled_work above refused_work counted")
	}
}

// TestProductFinishRootRuleSourcePins pins the finish's root rule: the
// anchor is recorded only from real_owner_task_ns_root's result (0), the
// refusal sets unrooted before adopt_fail, the rule checks the root dentry
// against its mount's root and walks mnt_parent to mnt_ns->root, and the
// per-binding count is zeroed with every recorded anchor.
func TestProductFinishRootRuleSourcePins(t *testing.T) {
	raw, err := os.ReadFile("bpf/opaque_real_owner_product_publisher.h")
	if err != nil {
		t.Fatal(err)
	}
	src := squashSpace(string(raw))
	for _, pin := range []string{
		"int nsroot = identity ? real_owner_task_ns_root(init, &anchor) : -1;",
		"int hostns = identity && !nsroot ? real_owner_task_host_userns(init) : 0;",
		"int rooted = identity && !nsroot && !hostns &&\n\t\t     anchor.mntns == state->init_mntns;",
		"else if (identity && hostns)\n\t\t\tstate->userns = hostns > 0 ? 1 : 2;",
		"result = inum == REAL_OWNER_INIT_USER_NS_INUM ? 0 : 1;",
		"#define REAL_OWNER_INIT_USER_NS_INUM 0xEFFFFFFDU",
		"state->userns = 0;",
		"if (identity && nsroot)\n\t\t\tstate->unrooted = nsroot > 0 ? 1 : 2;\n\t\telse if (identity && hostns)\n\t\t\tstate->userns = hostns > 0 ? 1 : 2;\n\t\telse\n\t\t\t/* No init identity, or its mount namespace changed:\n\t\t\t * nothing proven, one bad task (never the\n\t\t\t * container's own reason). */\n\t\t\tstate->bad = 1;\n\t\treal_owner_adopt_fail(state);\n\t\treal_owner_adopt_finish_own(slot, cgroup, state, started);\n\t\treturn OPAQUE_REAL_CMD_REFUSED;",
		"if (dentry != mnt_root) {\n\t\tresult = 1;\n\t\tgoto out;\n\t}",
		"if (m == ns_root) {\n\t\t\tresult = 0;\n\t\t\tgoto out;\n\t\t}",
		"if (mountpoint != parent_root) {\n\t\t\tresult = 1;\n\t\t\tgoto out;\n\t\t}",
		"root->root_mismatches = 0;",
		"root->refused_task = 0;",
		"root->refused_work = 0;",
		"root->stalled_task = 0;",
		"root->stalled_work = 0;",
		"state->unrooted = 0;",
	} {
		if !strings.Contains(src, squashSpace(pin)) {
			t.Errorf("root rule pin missing: %q", pin)
		}
	}
	if strings.Contains(src, squashSpace("!real_owner_task_root(init,")) {
		t.Error("the finish reads the anchor without the namespace root rule")
	}
	facts, err := os.ReadFile("../full/shared_pass_facts.h")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(facts), "SE_PF_ROOT_MISS(anchor);") != 2 {
		t.Error("every SE_PF_ROOT_MISMATCH of a pass is counted per binding too")
	}
}
