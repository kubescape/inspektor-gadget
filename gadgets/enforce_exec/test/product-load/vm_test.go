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
// (absolute paths), KERNEL_LOAD_KERNEL (major.minor) and KERNEL_LOAD_EXPECT
// (load or refuse), and writes the Markdown summary to kernel-load.md in
// this directory: in the VM, the host root is read-only and this directory
// (the test's working directory) is shared writable. It also runs the
// product kernel gate (fullruntime.SharedProductKernel) on the same kernel
// and fails unless the gate admits the kernel exactly when it accepts every
// program (its BTF has every attach target and its verifier accepts each). With KERNEL_LOAD_EXPECT=refuse the kernel must
// reject a program and the gate must refuse with its trace-target check.
package productload

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
)

// rejected is kernel-load.sh's line for an object the kernel rejected: its
// BTF has no attach target of a program (verdict-load exit 4) or its
// verifier rejected a program (exit 3). A missing object, a timeout, the
// headroom check or a load error is not.
var rejected = regexp.MustCompile(`(?m)^FAIL g19pkg[0-9]+\.bpf\.o: rejected by the kernel (verifier|BTF: no attach target for) `)

func TestBoot(t *testing.T) {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("uname -r: %s", strings.TrimSpace(string(release)))
}

// loadEnv reads the absolute paths and the kernel of the load from the
// environment, and returns them with the test's working directory.
func loadEnv(t *testing.T) (objects, images, verdictLoad, kernel, wd string) {
	t.Helper()
	path := func(name string) string {
		v := os.Getenv(name)
		if !filepath.IsAbs(v) {
			t.Fatalf("%s must be an absolute path, not %q", name, v)
		}
		return v
	}
	objects, images, verdictLoad = path("KERNEL_LOAD_OBJECTS"), path("KERNEL_LOAD_IMAGES"), path("KERNEL_LOAD_VERDICT_LOAD")
	if kernel = os.Getenv("KERNEL_LOAD_KERNEL"); kernel == "" {
		t.Fatal("KERNEL_LOAD_KERNEL is not set")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return objects, images, verdictLoad, kernel, wd
}

// loadOutcome reads a kernel-load.sh run: loaded when it passed, not loaded
// when the kernel rejected the object, and an error for any other failure
// (the run then proves nothing about this kernel).
func loadOutcome(out []byte, runErr error) (loaded bool, err error) {
	if runErr == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if errors.As(runErr, &exit) && exit.ExitCode() == 1 && rejected.Match(out) {
		return false, nil
	}
	return false, fmt.Errorf("kernel-load.sh: %w (not a load the kernel rejected)", runErr)
}

// TestKernelLoadLoaderError: kernel-load.sh with a loader that exits 1
// before it submits any program (/bin/false) is a harness failure, never a
// kernel that rejects the object, so it cannot pass a refuse row.
func TestKernelLoadLoaderError(t *testing.T) {
	objects, images, _, kernel, wd := loadEnv(t)
	var out bytes.Buffer
	cmd := exec.Command(filepath.Join(wd, "kernel-load.sh"), objects, images, "/bin/false", kernel, filepath.Join(t.TempDir(), "kernel-load.md"))
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()
	if loaded, err := loadOutcome(out.Bytes(), runErr); loaded || err == nil {
		t.Fatalf("a loader that exits 1 counts as a kernel rejection (loaded %v, err %v); kernel-load.sh output:\n%s", loaded, err, out.String())
	}
}

func TestKernelLoad(t *testing.T) {
	objects, images, verdictLoad, kernel, wd := loadEnv(t)
	expect := os.Getenv("KERNEL_LOAD_EXPECT")
	if expect != "load" && expect != "refuse" {
		t.Fatalf("KERNEL_LOAD_EXPECT must be load or refuse, not %q", expect)
	}
	summary := filepath.Join(wd, "kernel-load.md")
	var out bytes.Buffer
	cmd := exec.Command(filepath.Join(wd, "kernel-load.sh"), objects, images, verdictLoad, kernel, summary)
	cmd.Stdout, cmd.Stderr = io.MultiWriter(os.Stdout, &out), os.Stderr
	runErr := cmd.Run()
	loaded, err := loadOutcome(out.Bytes(), runErr)
	if err != nil {
		t.Fatal(err)
	}

	// The gate reads the active LSM list from securityfs.
	if _, err := os.Stat("/sys/kernel/security/lsm"); err != nil {
		if err := syscall.Mount("securityfs", "/sys/kernel/security", "securityfs", 0, ""); err != nil {
			t.Fatalf("mount securityfs: %v", err)
		}
	}
	id, gateErr := fullruntime.SharedProductKernel()
	gate := fmt.Sprintf("admitted %s", id.Release)
	if gateErr != nil {
		gate = fmt.Sprintf("refused: %v", gateErr)
	}
	t.Logf("gate %s; load passed %v", gate, loaded)
	if err := appendSummary(summary, fmt.Sprintf("Product kernel gate: %s. Expected: %s.\n\n", gate, expect)); err != nil {
		t.Fatal(err)
	}
	if (gateErr == nil) != loaded {
		t.Fatalf("the gate and the kernel disagree: gate %s, but load passed %v", gate, loaded)
	}
	switch expect {
	case "load":
		if !loaded {
			t.Fatal("the kernel rejected the product object; want load")
		}
	case "refuse":
		var check *fullruntime.KernelCheckError
		if loaded || !errors.As(gateErr, &check) || check.Check != fullruntime.KernelCheckTraceTarget {
			t.Fatalf("want the kernel to reject the object and the gate to refuse with %s; gate %s, load passed %v", fullruntime.KernelCheckTraceTarget, gate, loaded)
		}
	}
}

func appendSummary(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}
