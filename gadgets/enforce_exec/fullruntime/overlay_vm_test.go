// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build product_load_vm

package fullruntime

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Checks on a real kernel (a VM, root): TestMain uses the live overlay
// layout reader and module loader in this build, not the fakes. The CI job
// test-enforce-exec-product-load runs TestSharedImageOverlayLayoutLive and
// TestSharedImageOverlayLoaderBuiltinLive in vimto (its kernels have overlay
// built in); TestSharedImageOverlayAutoloadModule (overlay_module_vm_test.go,
// opt-in tag product_load_vm_module) needs overlay as a module and is run by
// hand (README.md, "Overlay layout").
func init() { sharedVMLive = true }

// vmRunTmpfs gives the VM the tmpfs /run a node has (systemd; a container
// has /dev/shm): the vimto root and /tmp are an overlay, which overlayfs
// refuses as an upper directory, and kernels up to 6.12 refuse the FMODE_BACKING
// probe's detached tmpfs (openOverlayProbeFiles).
func vmRunTmpfs(t *testing.T) {
	t.Helper()
	var st unix.Statfs_t
	if err := unix.Statfs("/run", &st); err == nil && st.Type == unix.TMPFS_MAGIC {
		return
	}
	if err := unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755"); err != nil {
		t.Fatalf("mount tmpfs on /run: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount("/run", unix.MNT_DETACH) })
}

// TestSharedImageOverlayLayoutLive: the overlay layout the product reads
// from this kernel's BTF (the overlay module's, or vmlinux when overlay is
// built in) is realfile before v6.13 and ovl_file from v6.13 (struct
// ovl_file exists iff the kernel has it), and the image constants carry it.
func TestSharedImageOverlayLayoutLive(t *testing.T) {
	vmRunTmpfs(t)
	release, err := kernelRelease()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernelBTFDigest()
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := overlayTypesSpec()
	if err != nil {
		t.Fatal(err)
	}
	files, err := btfStructs(overlay, "ovl_file")
	if err != nil {
		t.Fatal(err)
	}
	want := sharedImageOverlayLayoutRealFile
	if len(files) != 0 {
		want = sharedImageOverlayLayoutOvlFile
	}
	got, err := liveSharedImageOverlayLayout()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("%s: live layout %d, want %d", release, got, want)
	}
	constants, err := sharedImageOverlayConstants()
	if err != nil {
		t.Fatal(err)
	}
	if constants[sharedImageOverlayLayoutConstant] != want {
		t.Fatalf("constants layout %v, want %d", constants[sharedImageOverlayLayoutConstant], want)
	}
	if err := sharedImageOverlayUnavailable(); err != nil {
		t.Fatalf("overlay unavailable on a kernel with overlay: %v", err)
	}
	t.Logf("kernel %s vmlinux BTF %s -> overlay layout %d", release, digest, got)
}

// overlayModuleState reports whether overlay is a loaded module and whether
// the kernel knows the filesystem at all (built in or loaded).
func overlayModuleState(t *testing.T) (module, known bool) {
	t.Helper()
	mods, err := os.ReadFile("/proc/modules")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	fss, err := os.ReadFile("/proc/filesystems")
	if err != nil {
		t.Fatal(err)
	}
	return strings.HasPrefix(string(mods), "overlay ") || strings.Contains(string(mods), "\noverlay "),
		strings.Contains(string(fss), "\toverlay\n")
}

// TestSharedImageOverlayLoaderBuiltinLive: with overlay built in, the product
// reads the layout from vmlinux BTF and never needs the module loader; the
// loader itself (fsopen) still succeeds. Fails on a kernel without a
// built-in overlay.
func TestSharedImageOverlayLoaderBuiltinLive(t *testing.T) {
	vmRunTmpfs(t)
	if module, known := overlayModuleState(t); module || !known {
		t.Fatalf("overlay is not built in here (module %v, known %v)", module, known)
	}
	if _, err := os.Stat("/sys/kernel/btf/overlay"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlay module BTF on a built-in overlay: %v", err)
	}
	realLoader := overlayModuleLoader
	overlayModuleLoader = func() error {
		t.Error("module loader called with overlay built in")
		return errors.New("loader called")
	}
	c, err := sharedImageOverlayConstants()
	overlayModuleLoader = realLoader
	if err != nil {
		t.Fatal(err)
	}
	if c[sharedImageOverlayLayoutConstant] == sharedImageOverlayLayoutUnset || c[sharedImageFmodeBackingConstant] == uint32(0) {
		t.Fatalf("built-in overlay constants %v", c)
	}
	if err := sharedImageOverlayUnavailable(); err != nil {
		t.Fatalf("overlay unavailable: %v", err)
	}
	if err := autoloadOverlayModule(); err != nil {
		t.Fatalf("loader on a built-in overlay: %v", err)
	}
	t.Logf("built-in overlay constants %v", c)
}
