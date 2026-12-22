// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

// Command productimages packages the shared product objects that
// build-product.sh wrote, one directory per architecture
// (OBJECTS/<arch>/<profile>.bpf.o for amd64 and arm64; stage 1: one CO-RE
// object per profile and architecture for every kernel), into an OCI image
// layout: one kernel-neutral image per profile
// (fullruntime.BuildSharedProductImage), an index over one manifest per
// architecture, tagged with its local reference enforce-exec-shared:<profile>.
// It builds every image twice (the second time into a scratch store) and
// fails unless both builds have the same digests. It prints one OK line per
// image with its digests. With -json it writes one entry per built image:
// {profile, image, platforms: [{arch, objectSha256, manifestDigest}],
// indexDigest}. No digest is compared with a recorded one: the consumer
// records the digests of the image it ships.
//
// Usage: productimages [-json FILE] -objects DIR -layout DIR
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"oras.land/oras-go/v2/content/memory"
	"oras.land/oras-go/v2/content/oci"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullruntime"
)

type platform struct {
	Arch           string `json:"arch"`
	ObjectSHA256   string `json:"objectSha256"`
	ManifestDigest string `json:"manifestDigest"`
}

type entry struct {
	Profile     string     `json:"profile"`
	Image       string     `json:"image"`
	Platforms   []platform `json:"platforms"`
	IndexDigest string     `json:"indexDigest"`
}

// manifests formats the per-architecture manifest digests of platforms.
func manifests(platforms []fullruntime.SharedProductImagePlatform) string {
	var out []string
	for _, p := range platforms {
		out = append(out, p.Arch+" "+p.ManifestDigest)
	}
	return strings.Join(out, " ")
}

func main() {
	objects := flag.String("objects", "", "directory with the product objects, one build-product.sh OUTDIR per architecture: DIR/amd64, DIR/arm64")
	layout := flag.String("layout", "", "OCI image layout directory to write")
	out := flag.String("json", "", "write the built images as JSON to this file")
	flag.Parse()
	if *objects == "" || *layout == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(context.Background(), *objects, *layout, *out); err != nil {
		fmt.Fprintf(os.Stderr, "productimages: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, objects, layout, out string) error {
	store, err := oci.New(layout)
	if err != nil {
		return err
	}
	images := fullruntime.SharedProductImages()
	if len(images) == 0 {
		return fmt.Errorf("no product images")
	}
	var built []entry
	for _, image := range images {
		elfs := map[string][]byte{}
		for _, arch := range []string{"amd64", "arm64"} {
			elf, err := os.ReadFile(filepath.Join(objects, arch, image.Profile+".bpf.o"))
			if err != nil {
				return err
			}
			elfs[arch] = elf
		}
		got, err := fullruntime.BuildSharedProductImage(ctx, store, elfs, image.Profile)
		if err != nil {
			return fmt.Errorf("%s: %w", image.Profile, err)
		}
		again, err := fullruntime.BuildSharedProductImage(ctx, memory.New(), elfs, image.Profile)
		if err != nil {
			return fmt.Errorf("%s rebuild: %w", image.Profile, err)
		}
		if !reflect.DeepEqual(got, again) {
			return fmt.Errorf("%s: rebuild differs: manifests %s index %s, then %s %s", got.Image, manifests(got.Platforms), got.IndexDigest, manifests(again.Platforms), again.IndexDigest)
		}
		fmt.Printf("OK   %s manifests %s index %s\n", got.Image, manifests(got.Platforms), got.IndexDigest)
		e := entry{Profile: got.Profile, Image: got.Image, IndexDigest: got.IndexDigest}
		for _, p := range got.Platforms {
			e.Platforms = append(e.Platforms, platform{p.Arch, p.ObjectSHA256, p.ManifestDigest})
		}
		built = append(built, e)
	}
	if out == "" {
		return nil
	}
	data, err := json.MarshalIndent(built, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(data, '\n'), 0o644)
}
