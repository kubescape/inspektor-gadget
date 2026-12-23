// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// traceTargetSpec builds a kernel-like BTF spec with one function named
// proc_ns_file of the given parameters and return type, and other types.
func traceTargetSpec(t *testing.T, name string, params []btf.FuncParam, ret btf.Type, other ...btf.Type) *btf.Spec {
	t.Helper()
	fn := &btf.Func{Name: name, Type: &btf.FuncProto{Return: ret, Params: params}, Linkage: btf.StaticFunc}
	b, err := btf.NewBuilder(append(other, fn), nil)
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

// TestFsmountSettleTarget: the optional settle program is used only on
// mount_too_revealing(const struct super_block *, int *), and only where
// CO-RE finds every field it reads.
func TestFsmountSettleTarget(t *testing.T) {
	const name = "mount_too_revealing"
	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	pointer := func(name string, target btf.Type) btf.FuncParam {
		return btf.FuncParam{Name: name, Type: &btf.Pointer{Target: target}}
	}
	pidonly := func(name string, on uint64) btf.Type {
		return &btf.Enum{Name: name, Size: 4, Values: []btf.EnumValue{{Name: "PROC_PIDONLY_OFF"}, {Name: "PROC_PIDONLY_ON", Value: on}}}
	}
	super := &btf.Struct{Name: "super_block", Size: 16, Members: []btf.Member{
		{Name: "s_magic", Type: integer}, {Name: "s_fs_info", Type: &btf.Pointer{Target: (*btf.Void)(nil)}, Offset: 64},
	}}
	ns := &btf.Struct{Name: "pid_namespace", Size: 4, Members: []btf.Member{{Name: "level", Type: integer}}}
	info := func(field string, typ btf.Type) btf.Type {
		return &btf.Struct{Name: "proc_fs_info", Size: 16, Members: []btf.Member{
			{Name: "pid_ns", Type: &btf.Pointer{Target: ns}}, {Name: field, Type: typ, Offset: 64},
		}}
	}
	procfs := info("pidonly", pidonly("proc_pidonly", 1))
	sb := pointer("sb", &btf.Const{Type: super})
	flags := pointer("new_mnt_flags", integer)
	if err := checkFsmountSettleTarget(traceTargetSpec(t, name, []btf.FuncParam{sb, flags}, integer, procfs)); err != nil {
		t.Fatal(err)
	}
	// The program's own declaration has the same kind: with an int field
	// CO-RE finds nothing and the program settles nothing.
	src, err := os.ReadFile("bpf/opaque_real_owner_child_candidate.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "\tenum proc_pidonly___se_settle pidonly;\n") {
		t.Error("real_owner_fsmount_settle does not read pidonly as the kernel's enum proc_pidonly")
	}
	for c, spec := range map[string]*btf.Spec{
		"absent":          traceTargetSpec(t, name+".isra.0", []btf.FuncParam{sb, flags}, integer, procfs),
		"one parameter":   traceTargetSpec(t, name, []btf.FuncParam{sb}, integer, procfs),
		"swapped":         traceTargetSpec(t, name, []btf.FuncParam{flags, sb}, integer, procfs),
		"another struct":  traceTargetSpec(t, name, []btf.FuncParam{pointer("mnt", &btf.Struct{Name: "vfsmount"}), flags}, integer, procfs),
		"no proc_fs_info": traceTargetSpec(t, name, []btf.FuncParam{sb, flags}, integer),
		"no pidonly":      traceTargetSpec(t, name, []btf.FuncParam{sb, flags}, integer, info("subset", pidonly("proc_pidonly", 1))),
		"pidonly an int":  traceTargetSpec(t, name, []btf.FuncParam{sb, flags}, integer, info("pidonly", integer)),
		"another enum":    traceTargetSpec(t, name, []btf.FuncParam{sb, flags}, integer, info("pidonly", pidonly("proc_subset", 1))),
		"another value":   traceTargetSpec(t, name, []btf.FuncParam{sb, flags}, integer, info("pidonly", pidonly("proc_pidonly", 2))),
	} {
		if err := checkFsmountSettleTarget(spec); err == nil {
			t.Errorf("%s admitted", c)
		}
	}
}

// kfuncsExcept returns the product kfuncs as kernel BTF functions, without
// the ones named.
func kfuncsExcept(skip ...string) []btf.Type {
	var out []btf.Type
	for _, name := range productKfuncs {
		if !slices.Contains(skip, name) {
			out = append(out, &btf.Func{Name: name, Type: &btf.FuncProto{Return: (*btf.Void)(nil)}, Linkage: btf.GlobalFunc})
		}
	}
	return out
}

// TestKernelTraceTargets: the gate admits exactly
// bool proc_ns_file(const struct file *) with every product kfunc (#83: a
// kernel without them is refused up front, not by a failed load).
func TestKernelTraceTargets(t *testing.T) {
	boolean := &btf.Int{Name: "_Bool", Size: 1, Encoding: btf.Bool}
	file := btf.FuncParam{Name: "file", Type: &btf.Pointer{Target: &btf.Const{Type: &btf.Struct{Name: "file"}}}}
	if err := checkTraceTargets(traceTargetSpec(t, "proc_ns_file", []btf.FuncParam{file}, boolean, kfuncsExcept()...)); err != nil {
		t.Fatalf("proc_ns_file(file): %v", err)
	}
	for name, c := range map[string]struct {
		fn     string
		params []btf.FuncParam
		ret    btf.Type
		reason string
	}{
		"absent":         {"proc_ns_file_isra", []btf.FuncParam{file}, boolean, "no traceable proc_ns_file"},
		"two parameters": {"proc_ns_file", []btf.FuncParam{file, file}, boolean, "does not have one parameter"},
		"other struct":   {"proc_ns_file", []btf.FuncParam{{Name: "inode", Type: &btf.Pointer{Target: &btf.Struct{Name: "inode"}}}}, boolean, "is not a struct file"},
		"int":            {"proc_ns_file", []btf.FuncParam{file}, &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}, "does not return bool"},
	} {
		err := checkTraceTargets(traceTargetSpec(t, c.fn, c.params, c.ret, kfuncsExcept()...))
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
	// Each missing kfunc refuses, and the error names it.
	for _, kfunc := range productKfuncs {
		err := checkTraceTargets(traceTargetSpec(t, "proc_ns_file", []btf.FuncParam{file}, boolean, kfuncsExcept(kfunc)...))
		if want := "kfunc " + kfunc + " missing from vmlinux BTF"; err == nil || err.Error() != want {
			t.Errorf("without %s: %v, want %q", kfunc, err, want)
		}
	}
	// A 6.11 kernel BTF: the three kfuncs of 6.12, all named.
	err := checkTraceTargets(traceTargetSpec(t, "proc_ns_file", []btf.FuncParam{file}, boolean, kfuncsExcept("bpf_path_d_path", "bpf_get_task_exe_file", "bpf_put_file")...))
	if want := "kfunc bpf_get_task_exe_file, bpf_path_d_path, bpf_put_file missing from vmlinux BTF"; err == nil || err.Error() != want {
		t.Errorf("6.11: %v, want %q", err, want)
	}
}
