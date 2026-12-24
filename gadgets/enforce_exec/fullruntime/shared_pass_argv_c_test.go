// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildSharedPassArgv compiles the host contract of full/shared_pass_argv.h
// (testdata/shared_pass_argv.c) against header.
func buildSharedPassArgv(t *testing.T, header string) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal("C compiler required", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "shared_pass_argv.h"), []byte(header), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "shared-pass-argv")
	if out, err := exec.Command(cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
		"-iquote", dir, "testdata/shared_pass_argv.c", "-o", binary).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v\n%s", err, out)
	}
	return binary
}

// TestSharedPassArgvContract (SUB-10871): the judge's bounds (64 arguments,
// 4096 bytes with NULs) and faults (UNKNOWN, never a match), and the commit
// check against the kernel's final argv, direct and after an interpreter.
func TestSharedPassArgvContract(t *testing.T) {
	out, err := exec.Command(buildSharedPassArgv(t, mustRead(t, "../full/shared_pass_argv.h"))).CombinedOutput()
	if err != nil {
		t.Fatalf("argv contract: %v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}

// TestSharedPassArgvMutations: the contract fails each mutant that would
// judge argv the kernel does not run, or pass a check it cannot make.
func TestSharedPassArgvMutations(t *testing.T) {
	header := mustRead(t, "../full/shared_pass_argv.h")
	for _, m := range []struct{ name, from, to string }{
		{"cut string accepted", "if ((__u64)off + (__u64)n > SE_AV_MAX_BYTES) {", "if (0) {"},
		{"count bound dropped", "if (argc > (int)SE_AV_MAX_ARGS)\n\t\treturn SE_AV_COUNT;", ""},
		{"string fault ignored", "\tif (n <= 0) {\n\t\tc->reason = SE_AV_FAULT;\n\t\treturn 1;\n\t}\n\t/* A string", "\tif (n <= 0) {\n\t\tc->done = c->argc;\n\t\treturn 1;\n\t}\n\t/* A string"},
		{"direct count ignored", "\t\tif ((__u32)argc != n)\n\t\t\treturn SE_AV_CHANGED;\n", ""},
		{"verify fault is a match", "\tif (SE_AV_READ_USER(s->copy, len, (const void *)p))\n\t\treturn SE_AV_VERIFY_FAULT;", "\tif (SE_AV_READ_USER(s->copy, len, (const void *)p))\n\t\treturn SE_AV_OK;"},
		{"interp head unchecked", "\tif (!same)\n\t\treturn SE_AV_CHANGED;\n\treturn se_av_cmp_user", "\treturn se_av_cmp_user"},
	} {
		t.Run(m.name, func(t *testing.T) {
			if strings.Count(header, m.from) != 1 {
				t.Fatalf("mutation anchor %q found %d times", m.from, strings.Count(header, m.from))
			}
			mutant := strings.Replace(header, m.from, m.to, 1)
			if out, err := exec.Command(buildSharedPassArgv(t, mutant)).CombinedOutput(); err == nil {
				t.Fatalf("contract passed the mutant:\n%s", out)
			}
		})
	}
}
