// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build product_load_vm && product_load_vm_module

package fullruntime

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

// TestSharedImageOverlayAutoloadModule (by hand, root, overlay as a module,
// no overlay mounts): with overlay.ko unloaded the layout is unavailable and a
// FromImage build is refused with that reason; the product loader (fsopen)
// then loads the module and the layout is set. Fails, never skips, when
// overlay is not a module.
func TestSharedImageOverlayAutoloadModule(t *testing.T) {
	vmRunTmpfs(t)
	if module, _ := overlayModuleState(t); !module {
		t.Fatal("overlay is not a loaded module here: run on a kernel with CONFIG_OVERLAY_FS=m and overlay loaded")
	}
	if out, err := exec.Command("rmmod", "overlay").CombinedOutput(); err != nil {
		t.Fatalf("rmmod overlay (no overlay mount may exist): %v: %s", err, out)
	}
	if _, err := os.Stat("/sys/kernel/btf/overlay"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlay BTF still present after rmmod: %v", err)
	}
	realLoader := overlayModuleLoader
	overlayModuleLoader = func() error { return errors.New("autoload disabled for the test") }
	c, err := sharedImageOverlayConstants()
	overlayModuleLoader = realLoader
	if err != nil || c[sharedImageOverlayLayoutConstant] != sharedImageOverlayLayoutUnset {
		t.Fatalf("unloaded constants %v err %v", c, err)
	}
	if sharedImageOverlayUnavailable() == nil {
		t.Fatal("no overlay-unavailable reason with overlay unloaded")
	}
	x := &productImageIndex{resolver: noopImageResolver{}, overlayUnavailable: sharedImageOverlayUnavailable}
	if _, _, err := x.build(t.Context(), 0, 0, SharedInitIdentity{ContainerID: "c"}); !errors.Is(err, ErrSharedImageIndexUnavailable) {
		t.Fatalf("build with overlay unloaded: %v", err)
	}
	c, err = sharedImageOverlayConstants()
	if err != nil || c[sharedImageOverlayLayoutConstant] == sharedImageOverlayLayoutUnset {
		t.Fatalf("autoload did not set the layout: %v err %v", c, err)
	}
	if err := sharedImageOverlayUnavailable(); err != nil {
		t.Fatalf("unavailable reason not cleared after autoload: %v", err)
	}
	if module, _ := overlayModuleState(t); !module {
		t.Fatal("overlay module not loaded after autoload")
	}
	t.Logf("autoload set layout %v", c[sharedImageOverlayLayoutConstant])
}
