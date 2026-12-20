// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// A separate load-only probe isolates the typed map-backed alternative
// request ABI from the rule target's unrelated aggregate stack limit.
func TestOpaqueRealAltRequestKernelLoad(t *testing.T) {
	object := os.Getenv("IG_OPAQUE_REAL_ALT_REQUEST_OBJECT")
	if object == "" {
		t.Skip("set IG_OPAQUE_REAL_ALT_REQUEST_OBJECT to the opt-in rule object")
	}
	if os.Geteuid() != 0 {
		t.Skip("root required for verifier load")
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		t.Fatal(err)
	}
	const probe = "opaque_real_owner_alt_request_probe"
	program := spec.Programs[probe]
	if program == nil || program.Type != ebpf.SchedCLS {
		t.Fatalf("typed alternative probe missing or incompatible: %+v", program)
	}
	spec.Programs = map[string]*ebpf.ProgramSpec{probe: program}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	collection, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogSizeStart: 4 << 20},
	})
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			t.Logf("typed alternative request verifier:\n%+v", verifier)
		}
		t.Fatal(err)
	}
	collection.Close()
}
