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

// TestSharedProductUnpublishedSlotReuseAttached (IG #54): bindings removed
// before publishing (both pure Bind -> Remove and Bind -> refused Compile ->
// Remove, e.g. D1 argv) must free their route slots and scopes immediately on
// Remove across both route slots (0 and 1). Running more than
// profile.Bindings (2) such rounds on the same product node must leave both
// slots available, keep the node Ready and non-Degraded with no stale
// se_route_index entries, and allow pairs of normal Strict containers to bind,
// be enforced, be removed and recycle their slots cleanly afterwards.
//
//	IG_SHARED_PRODUCT_LAYOUT, IG_SHARED_PRODUCT_IMAGE, IG_SHARED_PRODUCT_PROFILE
//	                  as for TestSharedProductNodeReadyAttached
//	IG54_CGROUP_ROOT  a dedicated parent cgroup (basename ig54-*); the test
//	                  creates and removes its children
//	IG54_ROUNDS       unpublished pair rounds (default 6, min 3)
func TestSharedProductUnpublishedSlotReuseAttached(t *testing.T) {
	layout, image, profile := sharedProductAttachedEnv(t)
	root := os.Getenv("IG54_CGROUP_ROOT")
	if root == "" || !strings.HasPrefix(filepath.Base(root), "ig54-") {
		t.Skip("set IG54_CGROUP_ROOT to a dedicated ig54-* parent cgroup")
	}
	rounds := 6
	if v := os.Getenv("IG54_ROUNDS"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &rounds); err != nil || rounds < 3 {
			t.Fatalf("IG54_ROUNDS %q (want >= 3)", v)
		}
	}
	if err := checkSharedInitNamespaces(); err != nil {
		t.Fatalf("design 13.8: %v", err)
	}
	host, gcOf := sharedProductHost(t, layout, image)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	node, err := StartNode(WithSharedNodeHost(ctx, host), SharedNodeConfig{Profile: profile, ABI3Development: true, Image: image, ProductObjectSHA256: sharedProductAttachedObject(t)})
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = node.StopNode(context.WithoutCancel(ctx))
		}
	}()
	gc := gcOf()
	if err := node.Ready(gc); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	if got := node.config.Profile.Bindings; got != 2 {
		t.Fatalf("product profile has %d bindings, want 2", got)
	}
	mapOf := func(name string) *ebpf.Map {
		v, _ := gc.GetVar(operators.MapPrefix + name)
		m, _ := v.(*ebpf.Map)
		if m == nil {
			t.Fatalf("map %s not published", name)
		}
		return m
	}

	removed := map[uint64]string{}
	n := 0
	cgroup := func(name string) string {
		n++
		path := filepath.Join(root, fmt.Sprintf("ig54-%s-%d", name, n))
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
	scopeHeld := func(ino uint64) bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		return node.scopes[ino] != nil
	}
	bind := func(init *sharedPipeInit) *BindingSession {
		t.Helper()
		s, err := node.Bind(ctx, SharedBindingConfig{
			CgroupID:    init.ino,
			InitHostPID: uint32(init.cmd.Process.Pid),
			Acquire:     init.acquire,
		})
		if err != nil {
			t.Fatalf("Bind: %v", err)
		}
		return s
	}
	checkClean := func(step string) {
		t.Helper()
		if err := node.Ready(gc); err != nil {
			t.Fatalf("%s: Ready: %v", step, err)
		}
		if err := node.Degraded(gc); err != nil {
			t.Fatalf("%s: Degraded: %v", step, err)
		}
		var k, v uint64
		it := mapOf("se_route_index").Iterate()
		for it.Next(&k, &v) {
			if name, ok := removed[k]; ok {
				t.Fatalf("%s: se_route_index keeps removed cgroup %s (%d)", step, name, k)
			}
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
	}

	// Bind two unpublished containers at once across slots 0 and 1, refusing odd
	// rounds at Compile via D1 argv admission, then Remove both and verify both
	// slots and scopes are freed immediately.
	for r := 1; r <= rounds; r++ {
		px, py := cgroup("x"), cgroup("y")
		ix, iy := startSharedPipeInit(t, px, fmt.Sprintf("ig54-x-%d", r)), startSharedPipeInit(t, py, fmt.Sprintf("ig54-y-%d", r))
		sx, sy := bind(ix), bind(iy)
		if a, b := sx.Inspect().RouteSlot, sy.Inspect().RouteSlot; a+b != 1 {
			t.Fatalf("round %d: slots %d,%d, want 0 and 1", r, a, b)
		}
		if r%2 == 1 {
			argvPolicy := sharedM4Policy(fmt.Sprintf("ig54-argv-%d", r), "1", fullpolicy.Enforce, fullpolicy.Allow)
			argvPolicy.Rules[0].Target.Argv = &fullpolicy.Argv{Contains: []string{"needle"}}
			if _, err := sx.Compile(SharedBindingPolicy{Source: argvPolicy, Container: "x"}); !errors.Is(err, ErrSharedPredicateUnsupported) {
				t.Fatalf("round %d: Compile argv = %v, want ErrSharedPredicateUnsupported", r, err)
			}
		}
		if err := errors.Join(sx.Remove(ctx, 0), sy.Remove(ctx, 0)); err != nil {
			t.Fatalf("round %d: Remove: %v", r, err)
		}
		if !slotFree(0) || !slotFree(1) || scopeHeld(ix.ino) || scopeHeld(iy.ino) {
			t.Fatalf("round %d: after Remove slot0Free=%v slot1Free=%v scopeX=%v scopeY=%v",
				r, slotFree(0), slotFree(1), scopeHeld(ix.ino), scopeHeld(iy.ino))
		}
		for _, init := range []*sharedPipeInit{ix, iy} {
			init.stop()
			empty(init.path)
			removed[init.ino] = fmt.Sprintf("unpub-r%d", r)
		}
	}
	checkClean(fmt.Sprintf("after %d unpublished pair rounds", rounds))

	// Publish, enforce and recycle two Strict containers at once twice so the
	// second pair exercises slots recycled from the first pair.
	for pair := 1; pair <= 2; pair++ {
		pa, pb := cgroup("a"), cgroup("b")
		ia, ib := startSharedPipeInit(t, pa, fmt.Sprintf("ig54-a-%d", pair)), startSharedPipeInit(t, pb, fmt.Sprintf("ig54-b-%d", pair))
		sa, sb := bind(ia), bind(ib)
		for _, s := range []*BindingSession{sa, sb} {
			if _, err := s.Publish(ctx, SharedBindingPolicy{
				Source:    sharedM4Policy(fmt.Sprintf("ig54-ok-%d-%d", pair, s.Inspect().RouteSlot), "1", fullpolicy.Enforce, fullpolicy.Deny),
				Container: "ok",
			}); err != nil {
				t.Fatalf("pair %d publish: %v", pair, err)
			}
			if err := s.Inspect().Protected(1); err != nil {
				t.Fatalf("pair %d Protected: %v", pair, err)
			}
		}
		for _, init := range []*sharedPipeInit{ia, ib} {
			if verdict := init.smoke(t, ctx); verdict != "r0=0 r1000=126" {
				t.Fatalf("pair %d verdict = %q, want %q", pair, verdict, "r0=0 r1000=126")
			}
		}
		for _, s := range []*BindingSession{sa, sb} {
			if err := s.Remove(ctx, s.Inspect().Generation); err != nil {
				t.Fatalf("pair %d Remove: %v", pair, err)
			}
		}
		for _, init := range []*sharedPipeInit{ia, ib} {
			init.stop()
			empty(init.path)
			removed[init.ino] = fmt.Sprintf("ok-pair%d", pair)
		}
		for deadline := time.Now().Add(30 * time.Second); !slotFree(0) || !slotFree(1); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("pair %d: slots not recycled: slot0Free=%v slot1Free=%v", pair, slotFree(0), slotFree(1))
			}
		}
	}

	time.Sleep(2 * SharedFailClosedPollInterval)
	checkClean("final")
	if err := node.StopNode(context.WithoutCancel(ctx)); err != nil {
		t.Fatalf("StopNode: %v", err)
	}
	stopped = true
}
