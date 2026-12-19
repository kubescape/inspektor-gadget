// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/memory"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/oci"
)

// sharedMinimalObject compiles a one-program, one-map BPF object (no
// interpreter continuation, not a product object).
func sharedMinimalObject(t *testing.T) []byte {
	t.Helper()
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang required")
	}
	dir := t.TempDir()
	source, object := filepath.Join(dir, "minimal.bpf.c"), filepath.Join(dir, "minimal.bpf.o")
	const program = `#define SEC(n) __attribute__((section(n), used))
struct { int (*type)[2]; int (*max_entries)[1]; unsigned int *key; unsigned int *value; } minimal_map SEC(".maps");
SEC("socket") int minimal_prog(void *ctx) { return 0; }
char LICENSE[] SEC("license") = "GPL";
`
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(clang, "-target", "bpf", "-O2", "-g", "-c", source, "-o", object).CombinedOutput(); err != nil {
		t.Fatalf("clang: %v\n%s", err, out)
	}
	elf, err := os.ReadFile(object)
	if err != nil {
		t.Fatal(err)
	}
	return elf
}

// TestPushSharedImageDeterministic: fixed object and metadata bytes give
// fixed manifest and index digests (no timestamp, annotation or host input),
// in any store, and the index holds exactly that manifest for linux/amd64.
// The digests were reproduced independently from the OCI JSON encoding.
func TestPushSharedImageDeterministic(t *testing.T) {
	const (
		wantManifest = "sha256:dbbfa7c293f2f84f7cc9f278db176cf707164a67c9aac1fc0445231afef613c5"
		wantIndex    = "sha256:e8b0871df261757bddcd0398dbf25075fd4938274812da3c1b3a37bdad74165a"
	)
	elf, metadata := []byte("fixed object bytes"), []byte("name: fixed metadata\n")
	for range 2 {
		store := memory.New()
		manifest, index, err := pushSharedImage(t.Context(), store, elf, metadata, "amd64")
		if err != nil {
			t.Fatal(err)
		}
		if manifest.Digest.String() != wantManifest || index.Digest.String() != wantIndex {
			t.Fatalf("manifest %s index %s, want %s %s", manifest.Digest, index.Digest, wantManifest, wantIndex)
		}
		data, err := content.FetchAll(t.Context(), store, index)
		if err != nil {
			t.Fatal(err)
		}
		var got ocispec.Index
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Manifests) != 1 || got.Manifests[0].Digest != manifest.Digest || got.Manifests[0].MediaType != ocispec.MediaTypeImageManifest ||
			got.Manifests[0].Platform == nil || got.Manifests[0].Platform.Architecture != "amd64" || got.Manifests[0].Platform.OS != "linux" ||
			got.Annotations != nil || got.Manifests[0].Annotations != nil {
			t.Fatalf("index %+v", got)
		}
	}
}

// TestSharedProductImagePinsMatchTestdata: SharedProductImagePins equals
// testdata/shared_product_images.tsv line by line: one kernel-neutral image
// per profile, in profile order, named enforce-exec-shared:<profile>, one
// line per architecture in arch order with the profile's index repeated,
// whose object is the product object of its profile and architecture; each
// compiled-in profile is valid.
func TestSharedProductImagePinsMatchTestdata(t *testing.T) {
	f, err := os.Open("testdata/shared_product_images.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pins := SharedProductImagePins()
	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if line := scanner.Text(); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(lines) != len(pins)*len(sharedProductArches) || len(pins) != len(sharedProductProfiles) || len(pins) != 1 {
		t.Fatalf("%d testdata lines, %d pins, want %d", len(lines), len(pins), len(sharedProductProfiles))
	}
	var want []string
	for i, pin := range pins {
		if want := sharedProductProfiles[i].Name; pin.Profile != want {
			t.Errorf("pin %d: profile %s, want %s (profile order)", i, pin.Profile, want)
		}
		if pin.Image != "enforce-exec-shared:"+pin.Profile {
			t.Errorf("pin %d: image %s", i, pin.Image)
		}
		if _, err := pin.SharedProfile.Validate(); err != nil {
			t.Errorf("pin %d: profile %+v: %v", i, pin.SharedProfile, err)
		}
		if !strings.HasPrefix(pin.IndexDigest, "sha256:") {
			t.Errorf("pin %d: index %s", i, pin.IndexDigest)
		}
		if len(pin.Platforms) != len(sharedProductArches) {
			t.Fatalf("pin %d: %d platforms, want %v", i, len(pin.Platforms), sharedProductArches)
		}
		for j, p := range pin.Platforms {
			if p.Arch != sharedProductArches[j] {
				t.Errorf("pin %d platform %d: arch %s, want %s (arch order)", i, j, p.Arch, sharedProductArches[j])
			}
			if p.ObjectSHA256 != sharedProductObjects[p.Arch][pin.Profile] {
				t.Errorf("pin %d: %s object %s is not the %s product object", i, p.Arch, p.ObjectSHA256, pin.Profile)
			}
			if !strings.HasPrefix(p.ManifestDigest, "sha256:") {
				t.Errorf("pin %d: %s manifest %s", i, p.Arch, p.ManifestDigest)
			}
			want = append(want, strings.Join([]string{pin.Profile, pin.Image, p.Arch, p.ObjectSHA256, p.ManifestDigest, pin.IndexDigest}, "\t"))
		}
	}
	for i := range lines {
		if lines[i] != want[i] {
			t.Errorf("testdata line %d %q, pin %q", i, lines[i], want[i])
		}
	}
	// The result is a copy, its platforms included.
	pins[0].IndexDigest = "changed"
	pins[0].Platforms[0].ManifestDigest = "changed"
	if again := SharedProductImagePins()[0]; again.IndexDigest == "changed" || again.Platforms[0].ManifestDigest == "changed" {
		t.Fatal("SharedProductImagePins returned the table itself")
	}
}

// TestSharedProductImageProfileMatchesQualification: the compiled-in
// profile of each product object is the geometry the attached product tests
// run with (sharedProductAttachedProfile).
func TestSharedProductImageProfileMatchesQualification(t *testing.T) {
	for _, q := range sharedProductProfiles {
		want := sharedProductProfileFor(q.Task, q.Work)
		want.ExitTombstones = sharedProductExitTombstones
		if got := sharedProductImageProfile(q.Task, q.Work); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", q.Name, got, want)
		}
	}
}

// TestSharedProductImageName: the local reference scheme, and the
// normalized name it is tagged with in a layout.
func TestSharedProductImageName(t *testing.T) {
	got := sharedProductImageName("g19pkg128")
	if got != "enforce-exec-shared:g19pkg128" {
		t.Fatalf("image name %q", got)
	}
	domain, remainder := oci.SplitIGDomain(got)
	if domain+"/"+remainder != "ghcr.io/inspektor-gadget/gadget/enforce-exec-shared:g19pkg128" {
		t.Fatalf("normalized %s/%s", domain, remainder)
	}
}

// sharedProductTestObjects keys elf by every product architecture.
func sharedProductTestObjects(elf []byte) map[string][]byte {
	out := map[string][]byte{}
	for _, arch := range sharedProductArches {
		out[arch] = elf
	}
	return out
}

// TestBuildSharedProductImage: the same objects build the same digests in
// two stores, tagged with the normalized local reference: an index over one
// manifest per architecture, in arch order, each manifest the one a
// single-platform push of that object builds (an unchanged amd64 object keeps
// its manifest digest). The builders refuse a missing or an extra
// architecture; the exported builder refuses objects that are not the pinned
// ones and an unknown profile.
func TestBuildSharedProductImage(t *testing.T) {
	elf := sharedMinimalObject(t)
	objects := sharedProductTestObjects(elf)
	pin := SharedProductImagePins()[0]
	var first SharedProductImagePin
	for k := range 2 {
		store := memory.New()
		got, err := buildSharedProductImage(t.Context(), store, objects, pin.Profile)
		if err != nil {
			t.Fatal(err)
		}
		if k == 0 {
			first = got
		} else if !reflect.DeepEqual(got, first) {
			t.Fatalf("rebuild %+v, first %+v", got, first)
		}
		if got.Image != pin.Image || !reflect.DeepEqual(got.SharedProfile, pin.SharedProfile) {
			t.Fatalf("built %+v", got)
		}
		domain, remainder := oci.SplitIGDomain(got.Image)
		desc, err := store.Resolve(t.Context(), domain+"/"+remainder)
		if err != nil || desc.Digest.String() != got.IndexDigest || desc.MediaType != ocispec.MediaTypeImageIndex {
			t.Fatalf("resolve %s: %+v %v", got.Image, desc, err)
		}
		data, err := content.FetchAll(t.Context(), store, desc)
		if err != nil {
			t.Fatal(err)
		}
		var index ocispec.Index
		if err := json.Unmarshal(data, &index); err != nil {
			t.Fatal(err)
		}
		if len(index.Manifests) != len(sharedProductArches) || len(got.Platforms) != len(sharedProductArches) {
			t.Fatalf("index %+v, platforms %+v", index, got.Platforms)
		}
		sum := sha256.Sum256(elf)
		metadata, err := sharedImageMetadata(elf, pin.SharedProfile)
		if err != nil {
			t.Fatal(err)
		}
		for j, arch := range sharedProductArches {
			m, p := index.Manifests[j], got.Platforms[j]
			single, _, err := pushSharedImage(t.Context(), memory.New(), elf, metadata, arch)
			if err != nil {
				t.Fatal(err)
			}
			if m.Platform == nil || m.Platform.Architecture != arch || m.Platform.OS != "linux" || m.MediaType != ocispec.MediaTypeImageManifest ||
				m.Digest.String() != p.ManifestDigest || p.Arch != arch || p.ObjectSHA256 != hex.EncodeToString(sum[:]) || m.Digest != single.Digest {
				t.Fatalf("manifest %d: %+v, platform %+v, single-platform %s", j, m, p, single.Digest)
			}
		}
	}
	if _, err := BuildSharedProductImage(t.Context(), memory.New(), objects, pin.Profile); err == nil || errors.Is(err, ErrSharedProductImageMismatch) {
		t.Fatalf("objects outside the image pins: %v", err)
	}
	if _, err := buildSharedProductImage(t.Context(), memory.New(), objects, "g19pkg1024"); err == nil {
		t.Fatal("unknown profile built")
	}
	if _, err := buildSharedProductImage(t.Context(), memory.New(), map[string][]byte{"amd64": elf}, pin.Profile); err == nil {
		t.Fatal("image without an arm64 object built")
	}
	if _, err := buildSharedProductImage(t.Context(), memory.New(), map[string][]byte{"amd64": elf, "riscv64": elf}, pin.Profile); err == nil {
		t.Fatal("image with a riscv64 object built")
	}
	extra := sharedProductTestObjects(elf)
	extra["riscv64"] = elf
	if _, err := buildSharedProductImage(t.Context(), memory.New(), extra, pin.Profile); err == nil {
		t.Fatal("image with an extra riscv64 object built")
	}
}

// TestBuildSharedProductImageChecksDigests: the exported builder returns
// the image when its digests equal the pin, and an error wrapping
// ErrSharedProductImageMismatch (with the built digests) when a manifest or
// the index digest differs, so every caller fails on metadata or dependency
// drift. It refuses an object that is the pin of the other architecture
// only, before building anything.
func TestBuildSharedProductImageChecksDigests(t *testing.T) {
	amd, arm := sharedMinimalObject(t), append(sharedMinimalObject(t), 0)
	objects := map[string][]byte{"amd64": amd, "arm64": arm}
	pinned := SharedProductImagePins()[0]
	built, err := buildSharedProductImage(t.Context(), memory.New(), objects, pinned.Profile)
	if err != nil {
		t.Fatal(err)
	}
	saved := sharedProductImagePins
	t.Cleanup(func() { sharedProductImagePins = saved })
	drift := "sha256:" + strings.Repeat("0", 64)
	for name, tc := range map[string]struct {
		mutate   func(*sharedProductImagePin)
		mismatch bool
	}{
		"equal":                {func(*sharedProductImagePin) {}, false},
		"amd64 manifest drift": {func(p *sharedProductImagePin) { p.Platforms[0].ManifestDigest = drift }, true},
		"arm64 manifest drift": {func(p *sharedProductImagePin) { p.Platforms[1].ManifestDigest = drift }, true},
		"index drift":          {func(p *sharedProductImagePin) { p.Index = drift }, true},
	} {
		pin := sharedProductImagePin{Profile: pinned.Profile, Platforms: slices.Clone(built.Platforms), Index: built.IndexDigest}
		tc.mutate(&pin)
		sharedProductImagePins = []sharedProductImagePin{pin}
		got, err := BuildSharedProductImage(t.Context(), memory.New(), objects, pinned.Profile)
		if tc.mismatch != errors.Is(err, ErrSharedProductImageMismatch) || !tc.mismatch && err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(got.Platforms, built.Platforms) || got.IndexDigest != built.IndexDigest {
			t.Fatalf("%s: returned %+v %s, built %+v %s", name, got.Platforms, got.IndexDigest, built.Platforms, built.IndexDigest)
		}
		if tc.mismatch && (!strings.Contains(err.Error(), built.Platforms[1].ManifestDigest) || !strings.Contains(err.Error(), built.IndexDigest)) {
			t.Fatalf("%s: error without the built digests: %v", name, err)
		}
	}
	sharedProductImagePins = []sharedProductImagePin{{Profile: pinned.Profile, Platforms: slices.Clone(built.Platforms), Index: built.IndexDigest}}
	for name, objects := range map[string]map[string][]byte{
		"swapped":         {"amd64": arm, "arm64": amd},
		"arm64 as amd64":  {"amd64": arm, "arm64": arm},
		"missing arm64":   {"amd64": amd},
		"riscv64 instead": {"amd64": amd, "riscv64": arm},
		"extra riscv64":   {"amd64": amd, "arm64": arm, "riscv64": amd},
		"no objects":      {},
	} {
		got, err := BuildSharedProductImage(t.Context(), memory.New(), objects, pinned.Profile)
		if err == nil || errors.Is(err, ErrSharedProductImageMismatch) || got.IndexDigest != "" {
			t.Errorf("%s: %+v %v, want a refusal", name, got, err)
		}
	}
}
