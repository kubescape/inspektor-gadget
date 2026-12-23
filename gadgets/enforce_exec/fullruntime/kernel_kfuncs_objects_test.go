// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_product_objects

package fullruntime

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// TestProductKfuncsMatchObjects: the gate's kfuncs (productKfuncs, plus
// productOptionalKfuncs) are exactly the BTF extern functions (the kfuncs)
// of each product object in IG_ENFORCE_EXEC_PRODUCT_OBJECTS
// (comma-separated paths). The list cannot come from the ELF binding: the
// object's vmlinux.h declares every kfunc __weak. A kfunc added to the BPF
// sources and not to the gate fails here. Without the variable the test
// fails: it is only run on purpose (CI job test-enforce-exec-product-objects).
func TestProductKfuncsMatchObjects(t *testing.T) {
	list := strings.FieldsFunc(os.Getenv("IG_ENFORCE_EXEC_PRODUCT_OBJECTS"), func(r rune) bool { return r == ',' })
	if len(list) == 0 {
		t.Fatal("set IG_ENFORCE_EXEC_PRODUCT_OBJECTS to the g19pkg128.bpf.o objects that build-product.sh writes; this test never skips")
	}
	want := slices.Concat(productKfuncs, productOptionalKfuncs)
	slices.Sort(want)
	for _, path := range list {
		spec, err := btf.LoadSpec(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var got []string
		for typ := range spec.All() {
			if fn, ok := typ.(*btf.Func); ok && fn.Linkage == btf.ExternFunc {
				got = append(got, fn.Name)
			}
		}
		slices.Sort(got)
		got = slices.Compact(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: BTF extern functions %v, want productKfuncs and productOptionalKfuncs %v", path, got, want)
		}
	}
}
