// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
)

// countingProductHost is a SharedNodeHost whose Run counts and refuses, so
// StartNode returns right after the host was reached.
type countingProductHost struct{ runs int }

var errCountingHostRefused = errors.New("counting host refuses the gadget")

func (h *countingProductHost) host() SharedNodeHost {
	return SharedNodeHost{Run: func(context.Context, gadgetcontext.Option) (func(context.Context) error, <-chan error, error) {
		h.runs++
		return func(context.Context) error { return nil }, make(chan error), errCountingHostRefused
	}}
}

// TestSharedProductStartNodeKernelGate (StartNode part): on each kernel the
// gate admits the host's Run is reached exactly once; on every refused
// kernel it is never reached and the error is ErrSharedNativeUnavailable.
func TestSharedProductStartNodeKernelGate(t *testing.T) {
	kernels := productGateKernels()
	for name, k := range kernels {
		useProductKernel(t, k)
		h := &countingProductHost{}
		n, err := StartNode(WithSharedNodeHost(t.Context(), h.host()), sharedTestConfig())
		if n != nil || !errors.Is(err, errCountingHostRefused) || h.runs != 1 {
			t.Fatalf("%s: node=%v err=%v runs=%d, want the host reached once", name, n, err, h.runs)
		}
	}
	for name, mutate := range map[string]func(*fakeProductKernel){
		"unreadable BTF":      func(k *fakeProductKernel) { k.digest, k.digestErr = "", os.ErrPermission },
		"unreadable release":  func(k *fakeProductKernel) { k.releaseErr = os.ErrPermission },
		"unreadable build-id": func(k *fakeProductKernel) { k.buildIDErr = os.ErrPermission },
		"livepatch":           func(k *fakeProductKernel) { k.tainted = "32768" },
		"no bpf LSM":          func(k *fakeProductKernel) { k.lsm = "selinux" },
		"ftrace off":          func(k *fakeProductKernel) { k.ftrace = "0" },
		"other arch":          func(k *fakeProductKernel) { k.arch = "riscv64" },
	} {
		for kname, healthy := range kernels {
			k := *healthy
			mutate(&k)
			useProductKernel(t, &k)
			h := &countingProductHost{}
			n, err := StartNode(WithSharedNodeHost(t.Context(), h.host()), sharedTestConfig())
			if n != nil || !errors.Is(err, ErrSharedNativeUnavailable) || h.runs != 0 {
				t.Errorf("%s, %s: node=%v err=%v runs=%d, want refusal before Run", kname, name, n, err, h.runs)
			}
		}
	}
}

// TestSharedProductHostHasNoSeams (plan 3.6): the product host carries Run
// only.
func TestSharedProductHostHasNoSeams(t *testing.T) {
	typ := reflect.TypeFor[SharedNodeHost]()
	if typ.NumField() != 1 || typ.Field(0).Name != "Run" {
		t.Fatalf("SharedNodeHost has %d fields, want Run only", typ.NumField())
	}
	if _, ok := sharedNodeHostFrom(WithSharedNodeHost(t.Context(), SharedNodeHost{})); ok {
		t.Fatal("a host without Run selected the product path")
	}
}
