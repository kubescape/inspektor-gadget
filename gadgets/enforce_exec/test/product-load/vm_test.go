// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build product_load_vm

// Package productload runs the product load in a vimto VM through vimto's
// go test mode (CI job test-enforce-exec-product-load):
//
//	sudo --preserve-env=... CGO_ENABLED=0 PATH="$PATH" vimto -kernel <image> -memory 4096M -- \
//	  go test -tags product_load_vm -v -count=1 -run '^TestKernelLoad$' ./gadgets/enforce_exec/test/product-load/
//
// TestKernelLoad reads KERNEL_LOAD_OBJECTS, KERNEL_LOAD_IMAGES (the
// product-images.json of the same build) and KERNEL_LOAD_VERDICT_LOAD
// (absolute paths) and KERNEL_LOAD_KERNEL (major.minor), and writes the
// Markdown summary to kernel-load.md in this directory: in the VM, the host
// root is read-only and this directory (the test's working directory) is
// shared writable.
package productload

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoot(t *testing.T) {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("uname -r: %s", strings.TrimSpace(string(release)))
}

func TestKernelLoad(t *testing.T) {
	path := func(name string) string {
		v := os.Getenv(name)
		if !filepath.IsAbs(v) {
			t.Fatalf("%s must be an absolute path, not %q", name, v)
		}
		return v
	}
	objects, images, verdictLoad := path("KERNEL_LOAD_OBJECTS"), path("KERNEL_LOAD_IMAGES"), path("KERNEL_LOAD_VERDICT_LOAD")
	kernel := os.Getenv("KERNEL_LOAD_KERNEL")
	if kernel == "" {
		t.Fatal("KERNEL_LOAD_KERNEL is not set")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(wd, "kernel-load.sh"), objects, images, verdictLoad, kernel, filepath.Join(wd, "kernel-load.md"))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("kernel-load.sh: %v", err)
	}
}
