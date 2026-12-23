// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import "fmt"

// ContainerIdentity names a container by its runtime, full container ID and
// cgroup v2 identity, as an embedding owner reports it.
type ContainerIdentity struct {
	Runtime, ID string
	CgroupID    uint64
	CgroupPath  string
}

// MaxImageOrigins bounds the keys of an ImageOriginSnapshot.
const MaxImageOrigins = 65536

// ImageOriginKey identifies a regular lower file by stable backing identity.
// Major/minor use the kernel's 12:20 device encoding, not userspace dev_t bits.
type ImageOriginKey struct {
	Inode        uint64
	Major, Minor uint32
}

// ImageOriginSnapshot is an attestation from the trusted runtime owner, NEVER
// policy-authored input. Complete certifies ALL regular lower files plus a
// validated root/mount matrix and immutable lower roots. IG cannot establish
// those guarantees: the owner must reject mutable, nested, redirected or
// otherwise unsupported roots before supplying this snapshot.
type ImageOriginSnapshot struct {
	Complete bool
	Keys     []ImageOriginKey
}

// ValidateImageOriginSnapshot validates trusted native input without touching
// maps. Complete is an owner attestation, never a policy-provided assertion.
// A nil snapshot is valid (no image origins supplied).
func ValidateImageOriginSnapshot(snapshot *ImageOriginSnapshot) error {
	if snapshot == nil {
		return nil
	}
	if !snapshot.Complete {
		return fmt.Errorf("image-origin snapshot is incomplete")
	}
	if len(snapshot.Keys) > MaxImageOrigins {
		return fmt.Errorf("image-origin snapshot exceeds %d keys", MaxImageOrigins)
	}
	seen := make(map[ImageOriginKey]struct{}, len(snapshot.Keys))
	for _, key := range snapshot.Keys {
		if key.Inode == 0 || key.Major >= 1<<12 || key.Minor >= 1<<20 {
			return fmt.Errorf("invalid image-origin key")
		}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate image-origin key")
		}
		seen[key] = struct{}{}
	}
	return nil
}
