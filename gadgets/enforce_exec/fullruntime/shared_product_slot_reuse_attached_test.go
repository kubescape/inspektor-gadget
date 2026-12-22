// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// TestSharedProductRefusedSlotReuseAttached (IG #51): an adoption refused
// at verify (AdoptionIdentity: the init forked before Bind) on the SAME
// route slot, round after round, with a normal container bound, enforced
// and removed on that slot between the refusals. Every refusal must be
// released (its report cleared, the slot free) once its cgroup is empty,
// Strict and Audit; the node never runs out of binding capacity.
//
//	IG_SHARED_PRODUCT_LAYOUT, IG_SHARED_PRODUCT_IMAGE, IG_SHARED_PRODUCT_PROFILE
//	                  as for TestSharedProductNodeReadyAttached
//	IG51_CGROUP_ROOT  a dedicated parent cgroup (basename ig51-*); the test
//	                  creates and removes its children
//	IG51_ROUNDS       refusals per class (default 4)
func TestSharedProductRefusedSlotReuseAttached(t *testing.T) {
	layout, image, profile := sharedProductAttachedEnv(t)
	root := os.Getenv("IG51_CGROUP_ROOT")
	if root == "" || !strings.HasPrefix(filepath.Base(root), "ig51-") {
		t.Skip("set IG51_CGROUP_ROOT to a dedicated ig51-* parent cgroup")
	}
	rounds := 4
	if v := os.Getenv("IG51_ROUNDS"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &rounds); err != nil || rounds < 1 {
			t.Fatalf("IG51_ROUNDS %q", v)
		}
	}
	if err := checkSharedInitNamespaces(); err != nil {
		t.Fatalf("design 13.8: %v", err)
	}
	host, gcOf := sharedProductHost(t, layout, image)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Minute)
	defer cancel()
	node, err := StartNode(WithSharedNodeHost(ctx, host), SharedNodeConfig{Profile: profile, ABI3Development: true, Image: image, ProductObjectSHA256: sharedProductAttachedObject(t)})
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	defer func() { _ = node.StopNode(context.WithoutCancel(ctx)) }()
	publisher, err := node.livePublisher(false)
	live, ok := publisher.(*sharedLiveProductPublisher)
	if err != nil || !ok {
		t.Fatalf("node publisher %T (%v), want the product publisher", publisher, err)
	}
	cmd := live.cmd.(*productCommander)
	mapOf := func(name string) *ebpf.Map {
		value, _ := gcOf().GetVar(operators.MapPrefix + name)
		m, _ := value.(*ebpf.Map)
		if m == nil {
			t.Fatalf("map %s not published", name)
		}
		return m
	}
	state := func(slot uint32) string {
		raw, err := mapOf("opaque_real_adopt_state").LookupBytes(slot)
		st, derr := decodeSharedProductAdoptState(raw)
		r, rerr := cmd.productRoute(slot)
		return fmt.Sprintf("adopt{adopting %d failed %d adopted %d iterated %d bad %d quarantined %d missed %d gone %d recorded %d finishes %d cgroup %d} %v %v route{phase %d adopting %d fault %d cgroup %d incarnation %d early %d pins %d rec %+v} %v",
			st.Adopting, st.AdoptFailed, st.Adopted, st.Iterated, st.Bad, st.Quarantined, st.Missed, st.Gone, st.Recorded, st.Finishes, st.Cgroup, err, derr,
			r.State.Phase, r.Adopting, r.AdoptingFault, r.State.Cgroup, r.State.Incarnation, r.EarlyClaims, r.SourcePins, r.Rec, rerr)
	}
	n := 0
	cgroup := func(name string) string {
		n++
		path := filepath.Join(root, fmt.Sprintf("ig51-%s-%d", name, n))
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.WriteFile(filepath.Join(path, "cgroup.kill"), []byte("1"), 0)
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				if os.Remove(path) == nil {
					return
				}
			}
		})
		return path
	}
	empty := func(path string) {
		_ = os.WriteFile(filepath.Join(path, "cgroup.kill"), []byte("1"), 0)
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			raw, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
			if err != nil || strings.TrimSpace(string(raw)) == "" {
				return
			}
		}
		t.Errorf("cgroup %s not empty", path)
	}
	slotFree := func(slot uint32) bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		return node.host.scopeSlots[slot] == nil
	}
	failed := 0
	for _, class := range []struct {
		name string
		mode fullpolicy.Mode
	}{{"strict", fullpolicy.Enforce}, {"audit", fullpolicy.Audit}} {
		for r := 1; r <= rounds; r++ {
			// The refusal: the init forked before Bind.
			path := cgroup(class.name + "-refused")
			init := startSharedPipeInit(t, path, "ig51-refused-init")
			if _, code, err := init.run(ctx, "sleep 600 >/dev/null 2>&1 &"); err != nil || code != 0 {
				t.Fatalf("early fork: %d %v", code, err)
			}
			s, err := node.Bind(ctx, SharedBindingConfig{CgroupID: init.ino, InitHostPID: uint32(init.cmd.Process.Pid), Acquire: init.acquire})
			if err != nil {
				t.Fatalf("%s round %d: Bind: %v", class.name, r, err)
			}
			slot := s.Inspect().RouteSlot
			_, err = s.Publish(ctx, SharedBindingPolicy{Source: sharedM4Policy(fmt.Sprintf("ig51-%s-%d", class.name, r), "1", class.mode, fullpolicy.Allow), Container: "r"})
			var refused *ErrSharedAdoptionRefused
			if !errors.As(err, &refused) || refused.Reason != AdoptionRefusedIdentity {
				t.Fatalf("%s round %d: publish %v, want AdoptionIdentity", class.name, r, err)
			}
			t.Logf("%s round %d: refused on slot %d; %s", class.name, r, slot, state(slot))
			init.stop()
			empty(path)
			start := time.Now()
			var st SharedAdoptionStatus
			reported := true
			for time.Since(start) < 60*time.Second {
				if st, reported = live.adoptionStatus(slot); !reported && slotFree(slot) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			verdict := "RELEASED"
			if reported || !slotFree(slot) {
				verdict, failed = "NOT-RELEASED", failed+1
			}
			_, counts, _ := node.AdoptionReport()
			t.Logf("%s round %d slot %d: %s after %s; status %+v; counts %v; Degraded %v; %s", class.name, r, slot, verdict, time.Since(start).Round(time.Second), st, counts, node.Degraded(gcOf()), state(slot))
			if s.Remove(ctx, 1) != nil {
				_ = s.Remove(ctx, s.Inspect().Generation)
			}
			if verdict != "RELEASED" {
				continue
			}
			// A normal container bound, enforced and removed between refusals.
			okPath := cgroup(class.name + "-ok")
			okInit := startSharedPipeInit(t, okPath, "ig51-ok-init")
			ok, err := node.Bind(ctx, SharedBindingConfig{CgroupID: okInit.ino, InitHostPID: uint32(okInit.cmd.Process.Pid), Acquire: okInit.acquire})
			if err != nil {
				failed++
				t.Errorf("%s round %d: normal Bind: %v", class.name, r, err)
				continue
			}
			if _, err := ok.Publish(ctx, SharedBindingPolicy{Source: sharedM4Policy(fmt.Sprintf("ig51-ok-%s-%d", class.name, r), "1", class.mode, fullpolicy.Allow), Container: "ok"}); err != nil {
				failed++
				t.Errorf("%s round %d: normal publish: %v", class.name, r, err)
				continue
			}
			okSlot := ok.Inspect().RouteSlot
			// Checked before the removal, which (with the cleanup) still runs.
			if out, code, err := okInit.run(ctx, "/bin/true; echo ran"); err != nil || code != 0 || strings.TrimSpace(out) != "ran" {
				failed++
				t.Errorf("%s round %d: normal container on slot %d: %q %d %v, want \"ran\" 0", class.name, r, okSlot, out, code, err)
			}
			if err := ok.Remove(ctx, ok.Inspect().Generation); err != nil {
				t.Errorf("%s round %d: normal Remove: %v", class.name, r, err)
			}
			okInit.stop()
			empty(okPath)
			for deadline := time.Now().Add(30 * time.Second); !slotFree(okSlot) && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			}
			if !slotFree(okSlot) {
				failed++
				t.Errorf("%s round %d: normal container's slot %d still occupied after removal; %s", class.name, r, okSlot, state(okSlot))
			} else {
				t.Logf("%s round %d: normal container on slot %d released; %s", class.name, r, okSlot, state(okSlot))
			}
		}
	}
	if failed != 0 {
		t.Errorf("%d refusal(s) not released or normal binds failed", failed)
	}
}
