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

// sharedProductProfiles are the product object geometries, in pin order
// (build-product.sh PROFILES): name, per-binding TASK and WORK quota.
var sharedProductProfiles = []struct {
	Name       string
	Task, Work uint64
}{{"g19pkg64", 64, 8}, {"g19pkg128", 128, 32}, {"g19pkg256", 256, 32}, {"g19pkg512", 512, 16}}

// sharedProductImageProfile is the SharedProfile of the product q(task,
// work) object. Its geometry is compiled into the object and annotated on
// the image (two bindings, the product policy objects 4/0/0/0, 8 accepted
// UIDs, 2/1 inode facts, 128 image roots per binding, 8192 exit tombstones),
// as the attached product tests run it. The budget fields (CompileBytes 8 MiB,
// CompileConcurrency 2, TelemetryBytes 4096, RolloutBytes 4096,
// CandidateBytes 1 MiB, PossibleCPUs 64) are host-side runtime limits, not in
// the object or the image digests: these values are the qualification
// sizes. PossibleCPUs 64 is also the hard limit (Validate): a host with more
// possible CPUs is refused (ErrSharedNativeUnavailable, fail closed).
func sharedProductImageProfile(task, work uint64) SharedProfile {
	return SharedProfile{
		Version: SharedProfileVersion, Bindings: 2, PolicySlots: [4]uint64{4, 0, 0, 0},
		Tasks: 2 * task, Scratch: 2 * work, InodeFacts: 2, AcceptedUIDs: 8, Images: 2 * sharedImageLayersMax,
		CompileBytes: 8 << 20, CompileConcurrency: 2, TelemetryBytes: 4096, RolloutBytes: 4096, CandidateBytes: 1 << 20,
		PossibleCPUs:   64,
		PerBinding:     SharedQuota{Tasks: task, Scratch: work, InodeFacts: 1, AcceptedUIDs: 4, Images: sharedImageLayersMax},
		ExitTombstones: 8192,
	}
}

// sharedProductImageName is the local image reference of profile:
// enforce-exec-shared:<profile>. A product image is kernel-neutral (one CO-RE
// object per profile for every kernel).
func sharedProductImageName(profile string) string {
	return sharedProductImageRepository + ":" + profile
}

// sharedProductImagePin is one product image of
// testdata/shared_product_images.tsv: its platforms (one row each, in arch
// order) and the index over them.
type sharedProductImagePin struct {
	Profile   string
	Platforms []SharedProductImagePlatform
	Index     string
}

// sharedProductImagePins are the product images built from the pinned
// objects (neutral build paths), one per profile, in profile order, each an
// index over one manifest per architecture (sharedProductArches order).
// TestSharedProductImagePinsMatchTestdata requires them to equal
// testdata/shared_product_images.tsv; the product-objects CI job rebuilds
// the objects and the images and requires these digests. The image
// reference (its tag) is not part of any digest.
var sharedProductImagePins = []sharedProductImagePin{
	{Profile: "g19pkg64", Index: "sha256:27cf8ddb0d3bbcfa790bf0455ce50e35e4953d1cc9dead1aedc954fb07e1f728", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "90cd85a2e57ff777746079dba0ec3c114d2ff39a399de05174ef4791a6821df3", ManifestDigest: "sha256:204320826f6cf434fd56f80ee9f190147f7fff2511ed9ac6f5c2e5c3a1d33492"},
		{Arch: "arm64", ObjectSHA256: "d0863c7336b910f0869cedd9840f41a6e7baf14889b324aea2719172a5908c84", ManifestDigest: "sha256:184d1aa4ed2e433f1feddedaf5375d2d8c1a100839ad5eb404e99aa833d79a9d"},
	}},
	{Profile: "g19pkg128", Index: "sha256:8a3e4ec6dcd4b42c8a8fbecd1f4183961ab3f19fdb26eda6d7a15fd2c10949f1", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "df87db93ebacf404eb3bf5d6a8c64da8c655dda2b2128fc15fe3227defe53efc", ManifestDigest: "sha256:2dda530d5f687801591e24da39ef6474373969b124ba12ad9e2500d7667b6ba3"},
		{Arch: "arm64", ObjectSHA256: "fcccb5db80fb642fcf8bbd32c7b6ec9e9f0ac8e75eb479ce95430c780099f600", ManifestDigest: "sha256:532d8f9d514132bde717ae2f9ecfa47203d8807693a27117c4d46c81acd2a69e"},
	}},
	{Profile: "g19pkg256", Index: "sha256:3111e64d3721127449649dd55cf0e3ddb3ff9d55d83239ee0426b80fab736a2e", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "4603d8ca678bde3fb30e3131703ae79d30517d14756f8c86796d402bbe8693ab", ManifestDigest: "sha256:6e4223835a2e06f7bf930916879f6483b15fddb708245e29036377ac6e2bd90d"},
		{Arch: "arm64", ObjectSHA256: "460e7eacf90ef3362f25f13aceb800dee2ac7b85af42deaad580ae15a3cdc9be", ManifestDigest: "sha256:36c55a66afbe32ff32fb3911110912d9746c850c63b643a70856abf0ce0c6c2d"},
	}},
	{Profile: "g19pkg512", Index: "sha256:bccbd04e11f661b3b374f1cb50b291df798376f72e9ccbb16da513c7ee4b4edc", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "cf65be7de63262a8d429b083f6a59cbb730a5326ae31844a8f5b537c976ecdc4", ManifestDigest: "sha256:7299ea9bd098ad40076623c90cd40ac9dcbd6d71a4716943a906eb5d46d7a24b"},
		{Arch: "arm64", ObjectSHA256: "1ad8fe2fc55cd40719e2e0d9fc06d763b9a48e2f28a2ec718b00320f9c74a01e", ManifestDigest: "sha256:c904f0b9f0a73fb338ded8c7bdcd902092fe9fd8aa2a92ed43cf656aea2e9354"},
	}},
}

// SharedProductImagePlatform is one platform (linux/Arch) of a product
// image: the pinned product object of that architecture and the manifest
// holding it.
type SharedProductImagePlatform struct {
	// Arch is the Go architecture name (amd64, arm64).
	Arch string
	// ObjectSHA256 is the sha256 of the pinned product object of Arch.
	ObjectSHA256 string
	// ManifestDigest is the linux/Arch manifest. IG does not check it at run
	// time (its runtime binding is the product object digest of the running
	// architecture and the geometry annotations); the consumer (node-agent)
	// pins the manifest of the architecture it checks.
	ManifestDigest string
}

// SharedProductImagePin is one product gadget image: the image built by
// BuildSharedProductImage from the pinned product objects of Profile, one
// per architecture. It is kernel-neutral: the same image runs on every
// kernel the product kernel gate (SharedProductKernel) admits, each kernel
// pulling the manifest of its architecture.
type SharedProductImagePin struct {
	// Profile names the object geometry (g19pkg64/128/256/512).
	Profile string
	// Image is the local image reference in an image archive (tracers.tar):
	// enforce-exec-shared:<profile>.
	Image string
	// Platforms are the image's manifests, one per product architecture, in
	// arch order (amd64, arm64).
	Platforms []SharedProductImagePlatform
	// IndexDigest is the image index over the Platforms manifests, in that
	// order. IG does not check it at run time.
	IndexDigest string
	// SharedProfile is the object's profile: the geometry compiled into the
	// object, and the qualification sizes of the host-side runtime budgets
	// (sharedProductImageProfile).
	SharedProfile SharedProfile
}

// SharedProductImagePins returns every pinned product image, one per
// profile, in profile order (g19pkg64, 128, 256, 512). The slice and its
// Platforms are copies.
func SharedProductImagePins() []SharedProductImagePin {
	out := make([]SharedProductImagePin, 0, len(sharedProductImagePins))
	for _, p := range sharedProductImagePins {
		pin := SharedProductImagePin{
			Profile: p.Profile, Image: sharedProductImageName(p.Profile),
			Platforms: slices.Clone(p.Platforms), IndexDigest: p.Index,
		}
		for _, q := range sharedProductProfiles {
			if q.Name == p.Profile {
				pin.SharedProfile = sharedProductImageProfile(q.Task, q.Work)
			}
		}
		out = append(out, pin)
	}
	return out
}

// buildSharedProductImage pushes the product image of the product profile
// into store, one manifest per architecture of sharedProductArches (objects
// holds each one's object, keyed by arch, and nothing else), and tags its
// index with the normalized local reference. It checks neither the objects
// nor the digests against the pins (tests use it on non-product objects).
func buildSharedProductImage(ctx context.Context, store oras.Target, objects map[string][]byte, profile string) (SharedProductImagePin, error) {
	var none SharedProductImagePin
	if store == nil {
		return none, fmt.Errorf("missing image store")
	}
	out := SharedProductImagePin{Profile: profile, Image: sharedProductImageName(profile)}
	found := false
	for _, q := range sharedProductProfiles {
		if q.Name == profile {
			out.SharedProfile, found = sharedProductImageProfile(q.Task, q.Work), true
		}
	}
	if !found {
		return none, fmt.Errorf("unknown product profile %q", profile)
	}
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

// ErrSharedProductImageMismatch reports a built product image whose
// manifest or index digest differs from its pin: the metadata, packaging,
// emitter switch, profile or a dependency that encodes the metadata (viper,
// yaml.v3, oras, image-spec as resolved by the building module) changed.
var ErrSharedProductImageMismatch = errors.New("product image digest differs from its pin")

// BuildSharedProductImage builds the product image of profile from objects,
// the pinned product object of each architecture keyed by arch (amd64 and
// arm64, both required), into store, tagged with its local reference
// (SharedProductImagePin.Image, normalized under the IG default domain), and
// checks it against SharedProductImagePins. It refuses an object whose
// sha256 is not its architecture's pin. When a built manifest or the index
// digest differs from the pin it returns the built image (with its digests)
// and an error wrapping ErrSharedProductImageMismatch; the image is still in
// store, so the caller must not ship it.
func BuildSharedProductImage(ctx context.Context, store oras.Target, objects map[string][]byte, profile string) (SharedProductImagePin, error) {
	var pin *sharedProductImagePin
	for i, p := range sharedProductImagePins {
		if p.Profile == profile {
			pin = &sharedProductImagePins[i]
		}
	}
	if pin == nil {
		return SharedProductImagePin{}, fmt.Errorf("unknown product profile %q", profile)
	}
	for arch, elf := range objects {
		sum := sha256.Sum256(elf)
		object := hex.EncodeToString(sum[:])
		if !slices.ContainsFunc(pin.Platforms, func(p SharedProductImagePlatform) bool { return p.Arch == arch && p.ObjectSHA256 == object }) {
			return SharedProductImagePin{}, fmt.Errorf("object sha256 %s is not the pinned %s %s object", object, arch, profile)
		}
	}
	built, err := buildSharedProductImage(ctx, store, objects, profile)
	if err != nil {
		return SharedProductImagePin{}, err
	}
	if !slices.Equal(built.Platforms, pin.Platforms) || built.IndexDigest != pin.Index {
		return built, fmt.Errorf("%s: built %v index %s, pinned %v %s: %w", built.Image, built.Platforms, built.IndexDigest, pin.Platforms, pin.Index, ErrSharedProductImageMismatch)
	}
	return built, nil
}
