// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// kernelBTF returns a BTF spec that holds only the given types.
func kernelBTF(t *testing.T, types ...btf.Type) *btf.Spec {
	t.Helper()
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestMissingTargets(t *testing.T) {
	proto := &btf.FuncProto{Return: (*btf.Void)(nil)}
	kernel := kernelBTF(t,
		&btf.Func{Name: "bpf_lsm_file_open", Type: proto, Linkage: btf.GlobalFunc},
		&btf.Func{Name: "proc_ns_file", Type: proto, Linkage: btf.GlobalFunc},
		&btf.Typedef{Name: "btf_trace_sys_exit", Type: &btf.Pointer{Target: proto}},
	)
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
		"a_open":   {Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac, AttachTo: "file_open"},
		"b_chroot": {Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac, AttachTo: "path_chroot"},
		"c_ns":     {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFExit, AttachTo: "proc_ns_file"},
		"d_mount":  {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry, AttachTo: "mount_too_revealing"},
		"e_exit":   {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceRawTp, AttachTo: "sys_exit"},
		"f_fork":   {Type: ebpf.Tracing, AttachType: ebpf.AttachTraceRawTp, AttachTo: "sched_process_fork"},
		"g_sys":    {Type: ebpf.Syscall},
	}}
	names := []string{"a_open", "b_chroot", "c_ns", "d_mount", "e_exit", "f_fork", "g_sys"}
	none := func() ([]*btf.Spec, error) { return nil, nil }
	want := []string{"b_chroot lsm path_chroot", "d_mount function mount_too_revealing", "f_fork raw_tp sched_process_fork"}
	if got, err := missingTargets(spec, names, kernel, none); err != nil || !slices.Equal(got, want) {
		t.Fatalf("missing %v %v, want %v", got, err, want)
	}
	if got, err := missingTargets(spec, []string{"a_open", "c_ns", "e_exit", "g_sys"}, kernel, func() ([]*btf.Spec, error) {
		t.Fatal("module BTF read with every target in vmlinux")
		return nil, nil
	}); err != nil || len(got) != 0 {
		t.Fatalf("present targets reported missing: %v %v", got, err)
	}
	// A target in a loaded module's BTF is not missing.
	module := kernelBTF(t, &btf.Func{Name: "mount_too_revealing", Type: proto, Linkage: btf.GlobalFunc})
	withModule := func() ([]*btf.Spec, error) { return []*btf.Spec{module}, nil }
	if got, err := missingTargets(spec, names, kernel, withModule); err != nil || !slices.Equal(got, []string{"b_chroot lsm path_chroot", "f_fork raw_tp sched_process_fork"}) {
		t.Fatalf("with module BTF: missing %v %v", got, err)
	}
	// A module BTF read error is not a missing target.
	readErr := errors.New("permission denied")
	if got, err := missingTargets(spec, names, kernel, func() ([]*btf.Spec, error) { return nil, readErr }); !errors.Is(err, readErr) || len(got) != 0 {
		t.Fatalf("module read error: missing %v, err %v", got, err)
	}
	if !errors.Is(errTargetMissing, errTargetMissing) || verifierRejected(errTargetMissing) {
		t.Fatal("a missing target is its own result, not a verifier rejection")
	}
}
