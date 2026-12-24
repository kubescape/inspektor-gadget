// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"errors"
	"fmt"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestSharedProductBindingCapacityAttached: on the product object every one
// of its Bindings route slots binds and publishes a container; the next Bind
// is refused with ErrSharedBindingCapacity, and once one binding is removed
// and its container has ended the refused container binds into the freed
// slot. Environment as for
// TestAnchorRootUserNSAttached.
func TestSharedProductBindingCapacityAttached(t *testing.T) {
	e := anchorRootStart(t)
	n := int(e.node.config.Profile.Bindings)
	if n != sharedProductBindings {
		t.Fatalf("profile binds %d, want the product's %d", n, sharedProductBindings)
	}
	start := func(i int) *anchorRootContainer {
		t.Helper()
		id, err := anchorRootDocker("run", "-d", e.image, "/bin/sh", "-c", "exec sleep 3600")
		if err != nil {
			t.Fatalf("docker run %d: %s: %v", i, id, err)
		}
		c := &anchorRootContainer{id: id}
		t.Cleanup(c.kill)
		if err := c.locate(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	containers := make([]*anchorRootContainer, n+1)
	for i := range containers {
		containers[i] = start(i)
	}
	sessions := make([]*BindingSession, n)
	slots := map[uint32]bool{}
	for i := range n {
		s, err := e.bind(containers[i])
		if err != nil {
			t.Fatalf("bind %d of %d: %v", i+1, n, err)
		}
		mode := fullpolicy.Audit
		if i%2 == 1 {
			mode = fullpolicy.Enforce
		}
		policy := SharedBindingPolicy{Source: sharedM4Policy(fmt.Sprintf("cap-%d", i), "1", mode, fullpolicy.Allow), Container: "c"}
		if _, err := s.Publish(e.ctx, policy); err != nil {
			t.Fatalf("publish %d of %d: %v", i+1, n, err)
		}
		st := s.Inspect()
		if st.Fault != nil || !st.RouteReserved || slots[st.RouteSlot] {
			t.Fatalf("binding %d: %+v (slots so far %v)", i+1, st, slots)
		}
		slots[st.RouteSlot] = true
		sessions[i] = s
	}
	extra := containers[n]
	if s, err := e.node.Bind(e.ctx, SharedBindingConfig{CgroupID: extra.ino, InitHostPID: uint32(extra.pid), Acquire: extra.acquire}); s != nil || !errors.Is(err, ErrSharedBindingCapacity) {
		t.Fatalf("binding %d: session %v err %v, want ErrSharedBindingCapacity", n+1, s, err)
	}
	for i, s := range sessions {
		if st := s.Inspect(); st.Fault != nil || !st.RouteReserved {
			t.Fatalf("binding %d after the refusal: %+v", i+1, st)
		}
	}
	freed := sessions[0].Inspect().RouteSlot
	if err := sessions[0].Remove(e.ctx, 1); err != nil {
		t.Fatalf("remove binding 1: %v", err)
	}
	// The recycle frees the slot once the container's tasks have left
	// (their TASK credits drained); e.bind retries until then.
	containers[0].kill()
	s, err := e.bind(extra)
	if err != nil {
		t.Fatalf("binding %d after a remove: %v", n+1, err)
	}
	if got := s.Inspect().RouteSlot; got != freed {
		t.Fatalf("binding %d took slot %d, want the freed slot %d", n+1, got, freed)
	}
	if _, err := s.Publish(e.ctx, SharedBindingPolicy{Source: sharedM4Policy("cap-extra", "1", fullpolicy.Audit, fullpolicy.Allow), Container: "c"}); err != nil {
		t.Fatalf("publish binding %d: %v", n+1, err)
	}
	t.Logf("%d bindings published, binding %d refused with ErrSharedBindingCapacity, and bound into slot %d after a remove", n, n+1, freed)
}
