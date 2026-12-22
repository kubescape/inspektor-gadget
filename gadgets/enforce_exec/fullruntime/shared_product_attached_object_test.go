// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRecordedProductObject: the attached tests' expected object is the
// recorded digest, and only when the object file has it. An empty record, a
// different file or a missing file is refused, so the expected digest never
// comes from the file alone.
func TestRecordedProductObject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "g19pkg128.bpf.o")
	if err := os.WriteFile(path, []byte("object"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("object"))
	recorded := hex.EncodeToString(sum[:])
	if got, err := recordedProductObject(path, recorded); err != nil || got != recorded {
		t.Fatalf("recorded object: %q %v", got, err)
	}
	for _, tc := range []struct{ name, path, recorded, want string }{
		{"no record", path, "", "no recorded product object sha256"},
		{"another object", path, strings.Repeat("ab", 32), "is not the recorded"},
		{"no file", filepath.Join(t.TempDir(), "missing"), recorded, "no such file"},
	} {
		if got, err := recordedProductObject(tc.path, tc.recorded); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %q %v, want an error with %q", tc.name, got, err, tc.want)
		}
	}
}
