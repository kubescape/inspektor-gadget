// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"fmt"

	"oras.land/oras-go/v2"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/oci"
)

// buildSharedLayoutImage pushes one shared gadget image of elf for the
// platform arch into store and tags it ref (a short reference): a config
// layer with sharedImageMetadata(elf, profile), the object as the eBPF
// program layer, a manifest and an index tagged with the normalized
// reference the OCI handler resolves. It returns ref. The product-load
// layout builder (shared_product_layout_build_test.go) packages product and
// negative objects with it, also for another architecture on the build host.
func buildSharedLayoutImage(ctx context.Context, store oras.Target, elf []byte, profile SharedProfile, ref, arch string) (string, error) {
	if store == nil {
		return "", fmt.Errorf("missing image store")
	}
	if ref == "" {
		return "", fmt.Errorf("missing image reference")
	}
	if _, err := profile.Validate(); err != nil {
		return "", err
	}
	metadata, err := sharedImageMetadata(elf, profile)
	if err != nil {
		return "", err
	}
	_, top, err := pushSharedImage(ctx, store, elf, metadata, arch)
	if err != nil {
		return "", err
	}
	// The oci handler resolves the normalized reference (default domain
	// ghcr.io); gadgetcontext keeps the short name that StartNode pins.
	domain, remainder := oci.SplitIGDomain(ref)
	if err := store.Tag(ctx, top, domain+"/"+remainder); err != nil {
		return "", fmt.Errorf("tag %s: %w", ref, err)
	}
	return ref, nil
}
