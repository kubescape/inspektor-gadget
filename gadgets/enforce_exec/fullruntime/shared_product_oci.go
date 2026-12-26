// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	specs "github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/oci"
)

// The shared image metadata: the product gadget.yaml and the packaged
// attach declaration, merged in this order.
var (
	//go:embed candidate/gadget.yaml
	sharedCandidateGadgetYAMLData []byte
	//go:embed bpf/opaque_real_owner_child_candidate.programs.yaml
	sharedCandidatePackagingData []byte
)

// Media types of a gadget image.
const (
	sharedImageConfigMediaType  = "application/vnd.gadget.config.v1+yaml"
	sharedImageProgramMediaType = "application/vnd.gadget.ebpf.program.v1+binary"
)

// sharedImageMetadata is a shared image's gadget.yaml for elf: the product
// metadata merged with overlays (the diagnostic twins' only), its packaging
// for the object (sharedPackagingForObject), the geometry annotations of
// profile and, once the verdict emitter landed, the event ABI. Stage 1 (D1):
// no failure-frame attach_to target, so the metadata is the same for every
// kernel. yaml.Marshal sorts the keys, so the bytes are a function of the
// inputs and this source.
func sharedImageMetadata(elf []byte, profile SharedProfile, overlays ...[]byte) ([]byte, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(elf))
	if err != nil {
		return nil, fmt.Errorf("candidate object: %w", err)
	}
	files := append([][]byte{sharedCandidateGadgetYAMLData, sharedCandidatePackagingData}, overlays...)
	merged := viper.New()
	merged.SetConfigType("yaml")
	for k, data := range files {
		read := merged.MergeConfig
		if k == 0 {
			read = merged.ReadConfig
		}
		if err := read(bytes.NewReader(data)); err != nil {
			return nil, fmt.Errorf("candidate metadata %d: %w", k, err)
		}
	}
	shape := sharedObjectShapeOf(spec)
	merged, err = sharedPackagingForObject(merged, shape)
	if err != nil {
		return nil, err
	}
	// The live class change (K1-K3): advertised exactly when the object
	// carries its map and census command. Objects without them get the
	// same metadata as before.
	classChange, err := sharedClassChangeShape(shape)
	if err != nil {
		return nil, err
	}
	if classChange != "" {
		merged.Set("annotations."+SharedClassChangeAnnotation, classChange)
	}
	// Argv facts: advertised exactly when the object carries both maps.
	argv, err := sharedAnnotatedShape(shape, "argv", sharedArgvMaps, nil)
	if err != nil {
		return nil, err
	}
	if argv != "" {
		merged.Set("annotations."+SharedArgvAnnotation, argv)
	}
	for key, value := range sharedGeometryAnnotations(profile) {
		merged.Set(key, value)
	}
	if sharedVerdictEmitterLanded {
		merged.Set("annotations."+SharedEventABIAnnotation, SharedEventABIVersion)
	}
	return yaml.Marshal(merged.AllSettings())
}

// pushSharedManifest pushes the gadget manifest of elf with metadata into
// store: a config blob (metadata), the object as the eBPF program layer and a
// manifest over them. Nothing else is written (no annotations, no
// timestamps), so the manifest digest is a pure function of (elf, metadata).
// Blobs already in store are reused. It returns the manifest descriptor with
// its platform, linux/arch (the platform is in the index entry, not in the
// manifest).
func pushSharedManifest(ctx context.Context, store oras.Target, elf, metadata []byte, arch string) (ocispec.Descriptor, error) {
	config, err := pushSharedBlob(ctx, store, sharedImageConfigMediaType, metadata)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	layer, err := pushSharedBlob(ctx, store, sharedImageProgramMediaType, elf)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	manifest, err := json.Marshal(ocispec.Manifest{Versioned: specs.Versioned{SchemaVersion: 2}, Config: config, Layers: []ocispec.Descriptor{layer}})
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc, err := pushSharedBlob(ctx, store, ocispec.MediaTypeImageManifest, manifest)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc.Platform = &ocispec.Platform{Architecture: arch, OS: "linux"}
	return desc, nil
}

// pushSharedIndex pushes an image index holding manifests, in the given
// order, into store and returns its descriptor. Nothing else is written, so
// its digest is a pure function of the manifest descriptors.
func pushSharedIndex(ctx context.Context, store oras.Target, manifests ...ocispec.Descriptor) (ocispec.Descriptor, error) {
	index, err := json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, Manifests: manifests})
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	return pushSharedBlob(ctx, store, ocispec.MediaTypeImageIndex, index)
}

// pushSharedBlob pushes data as media into store; a blob already there is
// reused.
func pushSharedBlob(ctx context.Context, store oras.Target, media string, data []byte) (ocispec.Descriptor, error) {
	desc := content.NewDescriptorFromBytes(media, data)
	if err := store.Push(ctx, desc, bytes.NewReader(data)); err != nil && !errors.Is(err, errdef.ErrAlreadyExists) {
		return desc, fmt.Errorf("push %s: %w", media, err)
	}
	return desc, nil
}

// pushSharedImage pushes the single-platform gadget image of elf with
// metadata into store: its manifest (pushSharedManifest) and an index holding
// that one manifest for linux/arch. Both digests are a pure function of (elf,
// metadata, arch). It returns the manifest descriptor (with its platform) and
// the index's.
func pushSharedImage(ctx context.Context, store oras.Target, elf, metadata []byte, arch string) (ocispec.Descriptor, ocispec.Descriptor, error) {
	manifest, err := pushSharedManifest(ctx, store, elf, metadata, arch)
	if err != nil {
		return ocispec.Descriptor{}, ocispec.Descriptor{}, err
	}
	index, err := pushSharedIndex(ctx, store, manifest)
	if err != nil {
		return ocispec.Descriptor{}, ocispec.Descriptor{}, err
	}
	return manifest, index, nil
}

// sharedProductImageRepository is the local name of the product images in
// an image archive (the node-agent tracers.tar). It is never pushed to a
// registry; like any short gadget image name it resolves under the IG
// default domain (oci.SplitIGDomain).
const sharedProductImageRepository = "enforce-exec-shared"

// sharedProductProfiles are the product object geometries, in build order
// (build-product.sh PROFILES): name, per-binding TASK and WORK quota.
var sharedProductProfiles = []struct {
	Name       string
	Task, Work uint64
}{{"g19pkg128", 128, 32}}

// sharedProductBindings is the binding count of every product object
// (build-product.sh): at most 32 enforced containers per node.
const sharedProductBindings = 32

// sharedProductImageProfile is the SharedProfile of the product q(task,
// work) object. Its geometry is compiled into the object and annotated on
// the image (32 bindings; per binding 2 policy objects (64/0/0/0), 4 accepted
// UIDs, 1 inode fact, 128 image roots and 4096 exit tombstones), as the
// attached product tests run it. The budget fields (CompileBytes 8 MiB,
// CompileConcurrency 2, TelemetryBytes 4096, RolloutBytes 4096,
// CandidateBytes 1 MiB, PossibleCPUs 64) are host-side runtime limits, not in
// the object or the image digests: these values are the qualification
// sizes. PossibleCPUs 64 is also the hard limit (Validate): a host with more
// possible CPUs is refused (ErrSharedNativeUnavailable, fail closed).
func sharedProductImageProfile(task, work uint64) SharedProfile {
	const b = sharedProductBindings
	return SharedProfile{
		Version: SharedProfileVersion, Bindings: b, PolicySlots: [4]uint64{2 * b, 0, 0, 0},
		Tasks: b * task, Scratch: b * work, InodeFacts: b, AcceptedUIDs: 4 * b, Images: b * sharedImageLayersMax,
		CompileBytes: 8 << 20, CompileConcurrency: 2, TelemetryBytes: 4096, RolloutBytes: 4096, CandidateBytes: 1 << 20,
		PossibleCPUs:   64,
		PerBinding:     SharedQuota{Tasks: task, Scratch: work, InodeFacts: 1, AcceptedUIDs: 4, Images: sharedImageLayersMax},
		ExitTombstones: 4096 * b,
	}
}

// sharedProductImageName is the local image reference of profile:
// enforce-exec-shared:<profile>. A product image is kernel-neutral (one CO-RE
// object per profile for every kernel).
func sharedProductImageName(profile string) string {
	return sharedProductImageRepository + ":" + profile
}

// SharedProductImage is one product gadget image: the image
// BuildSharedProductImage builds from the product objects of Profile, one
// per architecture. It is kernel-neutral: the same image runs on every
// kernel the product kernel gate (SharedProductKernel) admits, each kernel
// pulling the manifest of its architecture. No digest is part of it: the
// objects and the image are built from source with every build, and the
// consumer records the digests of the image it ships.
type SharedProductImage struct {
	// Profile names the object geometry (g19pkg128).
	Profile string
	// Image is the local image reference in an image archive (tracers.tar):
	// enforce-exec-shared:<profile>.
	Image string
	// SharedProfile is the object's profile: the geometry compiled into the
	// object, and the qualification sizes of the host-side runtime budgets
	// (sharedProductImageProfile).
	SharedProfile SharedProfile
}

// SharedProductImagePlatform is one platform (linux/Arch) of a built
// product image: the sha256 of its product object and the manifest holding
// it.
type SharedProductImagePlatform struct {
	// Arch is the Go architecture name (amd64, arm64).
	Arch string
	// ObjectSHA256 is the hex sha256 of the product object of Arch (the
	// manifest's program layer digest).
	ObjectSHA256 string
	// ManifestDigest is the linux/Arch manifest.
	ManifestDigest string
}

// BuiltSharedProductImage is a product image as BuildSharedProductImage
// built it, with its digests.
type BuiltSharedProductImage struct {
	SharedProductImage
	// Platforms are the image's manifests, one per product architecture, in
	// arch order (amd64, arm64).
	Platforms []SharedProductImagePlatform
	// IndexDigest is the image index over the Platforms manifests, in that
	// order.
	IndexDigest string
}

// SharedProductImages returns every product image, one per profile, in
// profile order (g19pkg128 only).
func SharedProductImages() []SharedProductImage {
	out := make([]SharedProductImage, 0, len(sharedProductProfiles))
	for _, q := range sharedProductProfiles {
		out = append(out, SharedProductImage{Profile: q.Name, Image: sharedProductImageName(q.Name), SharedProfile: sharedProductImageProfile(q.Task, q.Work)})
	}
	return out
}

// BuildSharedProductImage pushes the product image of profile into store,
// one manifest per architecture of sharedProductArches (objects holds each
// one's object, keyed by arch, and nothing else), tags its index with the
// normalized local reference (SharedProductImage.Image, under the IG default
// domain) and returns its digests. It checks no digest: the same objects
// build the same image, and the caller records what it built.
func BuildSharedProductImage(ctx context.Context, store oras.Target, objects map[string][]byte, profile string) (BuiltSharedProductImage, error) {
	var none BuiltSharedProductImage
	if store == nil {
		return none, fmt.Errorf("missing image store")
	}
	i := slices.IndexFunc(SharedProductImages(), func(p SharedProductImage) bool { return p.Profile == profile })
	if i < 0 {
		return none, fmt.Errorf("unknown product profile %q", profile)
	}
	out := BuiltSharedProductImage{SharedProductImage: SharedProductImages()[i]}
	if len(objects) != len(sharedProductArches) {
		return none, fmt.Errorf("%s: %d objects, want one per architecture %v", profile, len(objects), sharedProductArches)
	}
	var manifests []ocispec.Descriptor
	for _, arch := range sharedProductArches {
		elf, ok := objects[arch]
		if !ok {
			return none, fmt.Errorf("%s: no %s object", profile, arch)
		}
		metadata, err := sharedImageMetadata(elf, out.SharedProfile)
		if err != nil {
			return none, fmt.Errorf("%s %s: %w", profile, arch, err)
		}
		manifest, err := pushSharedManifest(ctx, store, elf, metadata, arch)
		if err != nil {
			return none, err
		}
		manifests = append(manifests, manifest)
		sum := sha256.Sum256(elf)
		out.Platforms = append(out.Platforms, SharedProductImagePlatform{Arch: arch, ObjectSHA256: hex.EncodeToString(sum[:]), ManifestDigest: manifest.Digest.String()})
	}
	index, err := pushSharedIndex(ctx, store, manifests...)
	if err != nil {
		return none, err
	}
	domain, remainder := oci.SplitIGDomain(out.Image)
	if err := store.Tag(ctx, index, domain+"/"+remainder); err != nil {
		return none, fmt.Errorf("tag %s: %w", out.Image, err)
	}
	out.IndexDigest = index.Digest.String()
	return out, nil
}
