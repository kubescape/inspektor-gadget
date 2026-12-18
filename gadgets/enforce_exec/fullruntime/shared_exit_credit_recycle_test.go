// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"os"
	"strings"
	"testing"
)

// TestSharedExitCreditAccountRecycleSafe pins, from the BPF source, the two
// facts that make the per-binding exit-tombstone share (opaque_real_exit_accounts)
// a safe bound and let the high-water mark be a windowed Degraded rather than
// a sticky node fault (README "Node-health split", shared_host.go softWindow):
//
//   - The gauge is a pure delta of a looked-up pointer: it is written only with
//     __sync on the pointer bpf_map_lookup_elem returns, never replaced wholesale
//     (no bpf_map_update_elem) and never cleared on recycle (no bpf_map_delete_elem
//     on the accounts map). So an old container's tombstones in a recycled TASK
//     range keep counting in that range's share, and a new container there starts
//     with the share that is left.
//   - real_owner_exit_tomb_delete removes the tombstone row from se_exit_tombstones
//     BEFORE it lowers the gauge, so the gauge never undercounts the rows actually
//     held; with each of the two bindings capped at SE_EXIT_TOMBSTONE_ACCOUNT and
//     the shares summing to the map size, the table never holds more than 2 x that
//     cap, so the mark is a warning, not a lost-credit fault.
//
// If either breaks (a second writer, a reset-on-recycle, or the decrement moved
// before the delete) the mark can no longer be trusted as windowed: this test
// goes red, as the coordinator asked, before the mark is believed Degraded-only.
func TestSharedExitCreditAccountRecycleSafe(t *testing.T) {
	const src = "bpf/opaque_real_owner_child_candidate.bpf.c"
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	code := string(b)

	// Only insert (+1) and delete (-1) touch the gauge, via the looked-up
	// pointer; nothing replaces or clears the map entry itself.
	if n := strings.Count(code, "bpf_map_lookup_elem(&opaque_real_exit_accounts"); n != 2 {
		t.Errorf("opaque_real_exit_accounts looked up %d times, want 2 (insert and delete only); a new writer breaks the per-binding bound", n)
	}
	if n := strings.Count(code, "bpf_map_update_elem(&opaque_real_exit_accounts"); n != 0 {
		t.Errorf("opaque_real_exit_accounts replaced wholesale %d times, want 0: the share must stay a pure __sync delta so a recycled range keeps the old tombstones' count", n)
	}
	if n := strings.Count(code, "bpf_map_delete_elem(&opaque_real_exit_accounts"); n != 0 {
		t.Errorf("opaque_real_exit_accounts cleared %d times, want 0: the gauge is never reset on recycle", n)
	}

	// Delete before decrement, inside real_owner_exit_tomb_delete.
	const fn = "real_owner_exit_tomb_delete(__u64 key"
	i := strings.Index(code, fn+",") // the definition, not the forward call
	if i < 0 {
		i = strings.Index(code, fn)
	}
	if i < 0 {
		t.Fatalf("real_owner_exit_tomb_delete not found in %s", src)
	}
	body := code[i:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end]
	}
	del := strings.Index(body, "bpf_map_delete_elem(&se_exit_tombstones")
	dec := strings.Index(body, "bpf_map_lookup_elem(&opaque_real_exit_accounts")
	switch {
	case del < 0:
		t.Error("real_owner_exit_tomb_delete does not delete the se_exit_tombstones row")
	case dec < 0:
		t.Error("real_owner_exit_tomb_delete does not touch the account gauge")
	case del > dec:
		t.Error("real_owner_exit_tomb_delete lowers the account gauge before deleting the row: the gauge can then undercount live rows and the table can exceed 2 x the per-binding cap")
	}
}
