// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

type sharedRouteReadErrorPublisher struct {
	*sharedFakePublisher
	routeErr error
}

func (p *sharedRouteReadErrorPublisher) Route(slot uint32) (SharedRouteState, error) {
	if p.routeErr != nil {
		return SharedRouteState{}, p.routeErr
	}
	return p.sharedFakePublisher.Route(slot)
}

// TestSharedRemoveUnpublishedFreesSlot (IG #54): removing a live binding
// before it ever registered, published, withdrew or hit a faulted route
// outcome frees its route slot, physical pins and scope entry immediately
// without marking the cgroup withdrawn.
func TestSharedRemoveUnpublishedFreesSlot(t *testing.T) {
	sharedEnableTestStart(t)
	pub := newSharedFakePublisher()
	// An image built before argv facts, so an argv Compile is refused.
	host := &sharedFakeNativeHost{manifest: sharedProductPreArgvManifest()}
	n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(
		func(operators.GadgetContext) (SharedRoutePublisher, error) { return pub, nil })), sharedTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	installSharedPinTest(n)
	if n.config.Profile.Bindings != sharedProductBindings {
		t.Fatalf("profile has %d bindings, want %d", n.config.Profile.Bindings, sharedProductBindings)
	}

	argvPolicy := sharedTestSourcePolicy("argv", "1", "app")
	argvPolicy.Rules[0].Target.Argv = &fullpolicy.Argv{Contains: []string{"needle"}}
	strictPolicy := sharedTestSourcePolicy("strict", "1", "app")
	strictPolicy.Mode = fullpolicy.Enforce

	assertSlotFreed := func(t *testing.T, s *BindingSession, lease *sharedTestLease, cgroup uint64, slot uint32) {
		t.Helper()
		if lease.closes != 1 {
			t.Fatalf("cgroup %d: lease closes = %d, want 1", cgroup, lease.closes)
		}
		if st := s.Inspect(); !st.Removed || st.RouteReserved {
			t.Fatalf("cgroup %d: inspect after Remove = %+v, want Removed && !RouteReserved", cgroup, st)
		}
		n.mu.Lock()
		slotOwner := n.host.scopeSlots[slot]
		scope := n.scopes[cgroup]
		binding := n.bindings[cgroup]
		_, withdrawn := n.withdrawnCgroups[cgroup]
		n.mu.Unlock()
		if slotOwner != nil || scope != nil || binding != nil || withdrawn {
			t.Fatalf("cgroup %d slot %d: slotOwner=%v scope=%v binding=%v withdrawn=%v",
				cgroup, slot, slotOwner != nil, scope != nil, binding != nil, withdrawn)
		}
	}

	// Run more unpublished bindings than the node's route slots across the
	// pre-publish failure paths.
	for i := range int(n.config.Profile.Bindings) + 4 {
		cgroup := uint64(100 + i)
		lease := &sharedTestLease{}
		s, err := n.Bind(t.Context(), SharedBindingConfig{
			CgroupID:    cgroup,
			InitHostPID: 1,
			Acquire:     func(context.Context) (BindingLease, error) { return lease, nil },
		})
		if err != nil {
			t.Fatalf("round %d bind: %v", i, err)
		}
		slot := s.Inspect().RouteSlot
		switch i {
		case 0:
			// Plain Bind -> Remove without Compile or Publish.
		case 1:
			// Compile refused: the image has no argv facts.
			if _, err := s.Compile(SharedBindingPolicy{Source: argvPolicy, Container: "app"}); !errors.Is(err, ErrSharedPredicateUnsupported) {
				t.Fatalf("round %d compile argv: %v, want ErrSharedPredicateUnsupported", i, err)
			}
		case 2:
			// Compile refused by node-wide Strict refusal.
			n.mu.Lock()
			n.host.strictRefused = errors.New("agent pid namespace is not the initial one")
			n.mu.Unlock()
			_, err := s.Compile(SharedBindingPolicy{Source: strictPolicy, Container: "app"})
			n.mu.Lock()
			n.host.strictRefused = nil
			n.mu.Unlock()
			if !errors.Is(err, ErrSharedNativeUnavailable) {
				t.Fatalf("round %d compile strict: %v, want ErrSharedNativeUnavailable", i, err)
			}
		case 3:
			// Publish fails before committing anything in the kernel (Route returns ErrSharedRouteFree).
			pub.fault[slot] = errors.New("pre-commit refusal")
			if _, err := s.Publish(t.Context(), SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}); err == nil {
				t.Fatalf("round %d publish unexpectedly succeeded", i)
			}
			delete(pub.fault, slot)
		default:
			// Additional Bind -> Remove rounds past capacity.
		}
		if err := s.Remove(t.Context(), 0); err != nil {
			t.Fatalf("round %d remove: %v", i, err)
		}
		assertSlotFreed(t, s, lease, cgroup, slot)
	}

	// An unpublished Remove does not mark the cgroup withdrawn: rebinding the
	// same cgroup succeeds.
	rebindLease := &sharedTestLease{}
	rebound, err := n.Bind(t.Context(), SharedBindingConfig{
		CgroupID:    100,
		InitHostPID: 1,
		Acquire:     func(context.Context) (BindingLease, error) { return rebindLease, nil },
	})
	if err != nil {
		t.Fatalf("rebind after unpublished Remove: %v", err)
	}
	reboundSlot := rebound.Inspect().RouteSlot
	if err := rebound.Remove(t.Context(), 0); err != nil {
		t.Fatalf("remove rebound: %v", err)
	}
	assertSlotFreed(t, rebound, rebindLease, 100, reboundSlot)

	// Route slots remain usable for normal containers afterwards.
	normalA, err := n.Bind(t.Context(), SharedBindingConfig{
		CgroupID:    201,
		InitHostPID: 1,
		Acquire:     func(context.Context) (BindingLease, error) { return &sharedTestLease{}, nil },
	})
	if err != nil {
		t.Fatalf("bind normal A: %v", err)
	}
	normalB, err := n.Bind(t.Context(), SharedBindingConfig{
		CgroupID:    202,
		InitHostPID: 1,
		Acquire:     func(context.Context) (BindingLease, error) { return &sharedTestLease{}, nil },
	})
	if err != nil {
		t.Fatalf("bind normal B: %v", err)
	}
	if _, err := normalA.Publish(t.Context(), SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}); err != nil {
		t.Fatalf("publish normal A: %v", err)
	}
	if _, err := normalB.Publish(t.Context(), SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}); err != nil {
		t.Fatalf("publish normal B: %v", err)
	}
	sharedRequirePublished(t, normalA, 1)
	sharedRequirePublished(t, normalB, 1)
	if err := normalA.Remove(t.Context(), 1); err != nil {
		t.Fatalf("remove normal A: %v", err)
	}
	if err := normalB.Remove(t.Context(), 1); err != nil {
		t.Fatalf("remove normal B: %v", err)
	}
	if err := n.StopNode(t.Context()); err != nil {
		t.Fatalf("StopNode: %v", err)
	}
	if len(n.scopes) != 0 {
		t.Fatalf("scopes after StopNode = %d, want 0", len(n.scopes))
	}
}

func TestSharedRemoveUnpublishedKeepsFaultedAndLatchedSlots(t *testing.T) {
	t.Run("unconfirmed route read error", func(t *testing.T) {
		sharedEnableTestStart(t)
		basePub := newSharedFakePublisher()
		pub := &sharedRouteReadErrorPublisher{sharedFakePublisher: basePub}
		host := &sharedFakeNativeHost{manifest: sharedProductExactManifest()}
		n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(
			func(operators.GadgetContext) (SharedRoutePublisher, error) { return pub, nil })), sharedTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		installSharedPinTest(n)

		lease := &sharedTestLease{}
		s, err := n.Bind(t.Context(), SharedBindingConfig{
			CgroupID:    31,
			InitHostPID: 1,
			Acquire:     func(context.Context) (BindingLease, error) { return lease, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		slot := s.Inspect().RouteSlot
		basePub.fault[slot] = errors.New("publish failed")
		pub.routeErr = errors.New("route map unreadable")
		if _, err := s.Publish(t.Context(), SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}); err == nil {
			t.Fatal("expected publish error")
		}
		if st := s.Inspect(); st.RoutePublished || st.Fault == nil {
			t.Fatalf("inspect after read error = %+v, want !RoutePublished with Fault", st)
		}
		if err := s.Remove(t.Context(), 0); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		n.mu.Lock()
		slotOwner := n.host.scopeSlots[slot]
		scope := n.scopes[31]
		n.mu.Unlock()
		if slotOwner == nil || scope == nil || lease.closes != 0 {
			t.Fatalf("faulted unpublished slot released prematurely: owner=%v scope=%v closes=%d",
				slotOwner != nil, scope != nil, lease.closes)
		}
		if err := n.StopNode(t.Context()); err != nil {
			t.Fatalf("StopNode: %v", err)
		}
		if lease.closes != 1 || len(n.scopes) != 0 {
			t.Fatalf("StopNode cleanup: closes=%d scopes=%d", lease.closes, len(n.scopes))
		}
	})

	t.Run("publish unknown latches slot", func(t *testing.T) {
		sharedEnableTestStart(t)
		cmd := &sharedFakeCommander{
			publishErr: &ErrSharedPublishUnknown{
				Slot:   0,
				Cgroup: 41,
				Scope:  7,
				Err:    fmt.Errorf("lost: %w", errSharedPublishUnknown),
			},
		}
		p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
		host := &sharedFakeNativeHost{manifest: sharedProductExactManifest()}
		n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(
			func(operators.GadgetContext) (SharedRoutePublisher, error) { return p, nil })), sharedTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		installSharedPinTest(n)

		lease := &sharedTestLease{}
		s, err := n.Bind(t.Context(), SharedBindingConfig{
			CgroupID:    41,
			InitHostPID: 1,
			Acquire:     func(context.Context) (BindingLease, error) { return lease, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		slot := s.Inspect().RouteSlot
		if _, err := s.Publish(t.Context(), SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}); !errors.Is(err, errSharedPublishUnknown) {
			t.Fatalf("publish err = %v, want errSharedPublishUnknown", err)
		}
		if err := s.Remove(t.Context(), 0); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		n.mu.Lock()
		slotOwner := n.host.scopeSlots[slot]
		scope := n.scopes[41]
		_, withdrawn := n.withdrawnCgroups[41]
		n.mu.Unlock()
		if slotOwner == nil || scope == nil || !withdrawn || lease.closes != 0 {
			t.Fatalf("latched slot released prematurely: owner=%v scope=%v withdrawn=%v closes=%d",
				slotOwner != nil, scope != nil, withdrawn, lease.closes)
		}
		if err := n.StopNode(t.Context()); err != nil {
			t.Fatalf("StopNode: %v", err)
		}
		if lease.closes != 1 || len(n.scopes) != 0 {
			t.Fatalf("StopNode cleanup: closes=%d scopes=%d", lease.closes, len(n.scopes))
		}
	})

	t.Run("pin close error retains scope until teardown", func(t *testing.T) {
		sharedEnableTestStart(t)
		pub := newSharedFakePublisher()
		host := &sharedFakeNativeHost{manifest: sharedProductExactManifest()}
		n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(
			func(operators.GadgetContext) (SharedRoutePublisher, error) { return pub, nil })), sharedTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		installSharedPinTest(n)

		lease := &sharedFailCloseLease{fail: true}
		s, err := n.Bind(t.Context(), SharedBindingConfig{
			CgroupID:    51,
			InitHostPID: 1,
			Acquire:     func(context.Context) (BindingLease, error) { return lease, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		slot := s.Inspect().RouteSlot
		if err := s.Remove(t.Context(), 0); err == nil {
			t.Fatal("expected pin close error from Remove")
		}
		n.mu.Lock()
		slotOwner := n.host.scopeSlots[slot]
		scope := n.scopes[51]
		binding := n.bindings[51]
		n.mu.Unlock()
		if slotOwner != nil || scope == nil || binding != nil || !s.Inspect().Removed {
			t.Fatalf("unexpected state after failed pin close: slotOwner=%v scope=%v binding=%v removed=%v",
				slotOwner != nil, scope != nil, binding != nil, s.Inspect().Removed)
		}
		lease.fail = false
		if err := n.StopNode(t.Context()); err != nil {
			t.Fatalf("StopNode: %v", err)
		}
		if lease.closes != 1 || len(n.scopes) != 0 {
			t.Fatalf("StopNode cleanup: closes=%d scopes=%d", lease.closes, len(n.scopes))
		}
	})
}

func TestSharedBindCanceledAfterReserveFreesSlot(t *testing.T) {
	sharedEnableTestStart(t)
	pub := newSharedFakePublisher()
	host := &sharedFakeNativeHost{manifest: sharedProductExactManifest()}
	n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(
		func(operators.GadgetContext) (SharedRoutePublisher, error) { return pub, nil })), sharedTestConfig())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	n.prepareBinding = func(_ context.Context, c SharedBindingConfig, l BindingLease) (*sharedPhysicalPins, error) {
		// Cancel after preparing pins so bindPhysicalScope reserves a route slot
		// before observing ctx.Err() and rolling back via Remove.
		cancel()
		return &sharedPhysicalPins{
			lease: l, cgroupID: c.CgroupID, initPID: c.InitHostPID, start: "test-start", identity: [2]uint64{1, c.CgroupID},
			checkTest:    func(context.Context) error { return nil },
			identityTest: &SharedInitIdentity{TGID: c.InitHostPID, StartTicks: 4242, MountNS: 4026531840 + c.CgroupID},
		}, nil
	}

	lease := &sharedTestLease{}
	s, err := n.Bind(ctx, SharedBindingConfig{
		CgroupID:    61,
		InitHostPID: 1,
		Acquire:     func(context.Context) (BindingLease, error) { return lease, nil },
	})
	if s != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Bind = (%v, %v), want (nil, context.Canceled)", s, err)
	}
	if lease.closes != 1 {
		t.Fatalf("lease closes = %d, want 1", lease.closes)
	}
	n.mu.Lock()
	for slot, owner := range n.host.scopeSlots {
		if owner != nil {
			n.mu.Unlock()
			t.Fatalf("slot %d still occupied after canceled Bind", slot)
		}
	}
	scopes := len(n.scopes)
	bindings := len(n.bindings)
	n.mu.Unlock()
	if scopes != 0 || bindings != 0 {
		t.Fatalf("scopes=%d bindings=%d after canceled Bind, want 0", scopes, bindings)
	}

	installSharedPinTest(n)
	for _, cgroup := range []uint64{62, 63} {
		b, err := n.Bind(t.Context(), SharedBindingConfig{
			CgroupID:    cgroup,
			InitHostPID: 1,
			Acquire:     func(context.Context) (BindingLease, error) { return &sharedTestLease{}, nil },
		})
		if err != nil {
			t.Fatalf("bind cgroup %d after canceled Bind: %v", cgroup, err)
		}
		if err := b.Remove(t.Context(), 0); err != nil {
			t.Fatalf("remove cgroup %d: %v", cgroup, err)
		}
	}
	if err := n.StopNode(t.Context()); err != nil {
		t.Fatalf("StopNode: %v", err)
	}
}

func TestSharedBindCleanupPinCloseErrorReturnsNilSession(t *testing.T) {
	sharedEnableTestStart(t)
	pub := newSharedFakePublisher()
	host := &sharedFakeNativeHost{manifest: sharedProductExactManifest()}
	n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(
		func(operators.GadgetContext) (SharedRoutePublisher, error) { return pub, nil })), sharedTestConfig())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	n.prepareBinding = func(_ context.Context, c SharedBindingConfig, l BindingLease) (*sharedPhysicalPins, error) {
		cancel()
		return &sharedPhysicalPins{
			lease: l, cgroupID: c.CgroupID, initPID: c.InitHostPID, start: "test-start", identity: [2]uint64{1, c.CgroupID},
			checkTest:    func(context.Context) error { return nil },
			identityTest: &SharedInitIdentity{TGID: c.InitHostPID, StartTicks: 4242, MountNS: 4026531840 + c.CgroupID},
		}, nil
	}

	lease := &sharedFailCloseLease{fail: true}
	s, err := n.Bind(ctx, SharedBindingConfig{
		CgroupID:    71,
		InitHostPID: 1,
		Acquire:     func(context.Context) (BindingLease, error) { return lease, nil },
	})
	if s != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Bind = (%v, %v), want (nil, context.Canceled joined with pin close error)", s, err)
	}
	n.mu.Lock()
	for slot, owner := range n.host.scopeSlots {
		if owner != nil {
			n.mu.Unlock()
			t.Fatalf("slot %d still occupied after cleanup pin-close error", slot)
		}
	}
	scope := n.scopes[71]
	binding := n.bindings[71]
	n.mu.Unlock()
	if scope == nil || binding != nil {
		t.Fatalf("unexpected state after Bind cleanup pin-close error: scope=%v binding=%v", scope != nil, binding != nil)
	}

	lease.fail = false
	if err := n.StopNode(t.Context()); err != nil {
		t.Fatalf("StopNode: %v", err)
	}
	if lease.closes != 1 || len(n.scopes) != 0 {
		t.Fatalf("StopNode cleanup: closes=%d scopes=%d", lease.closes, len(n.scopes))
	}
}
