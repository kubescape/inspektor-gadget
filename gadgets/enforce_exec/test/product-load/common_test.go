// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package productload

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestImagesObjectSHA256 runs common.sh's images_object_sha256 on
// cmd/productimages -json output. A key of one image or platform entry never
// counts for another entry.
func TestImagesObjectSHA256(t *testing.T) {
	sum := func(c string) string { return strings.Repeat(c, 64) }
	for _, tc := range []struct {
		name, json, want string
	}{
		{"recorded", `[
  {
    "profile": "g19pkg128",
    "image": "enforce-exec-shared:g19pkg128",
    "platforms": [
      {
        "arch": "amd64",
        "objectSha256": "` + sum("a") + `"
      },
      {
        "arch": "arm64",
        "objectSha256": "` + sum("b") + `"
      }
    ]
  }
]`, sum("a")},
		{"arch of an earlier platform", `[
  {
    "profile": "g19pkg128",
    "platforms": [
      {
        "arch": "amd64"
      },
      {
        "objectSha256": "` + sum("b") + `"
      }
    ]
  }
]`, ""},
		{"profile of an earlier image", `[
  {
    "profile": "g19pkg128",
    "platforms": []
  },
  {
    "platforms": [
      {
        "arch": "amd64",
        "objectSha256": "` + sum("c") + `"
      }
    ]
  }
]`, ""},
		{"two entries", `[
  {
    "profile": "g19pkg128",
    "platforms": [
      {
        "arch": "amd64",
        "objectSha256": "` + sum("a") + `"
      },
      {
        "arch": "amd64",
        "objectSha256": "` + sum("d") + `"
      }
    ]
  }
]`, ""},
		{"not a sha256", `[
  {
    "profile": "g19pkg128",
    "platforms": [
      {
        "arch": "amd64",
        "objectSha256": "abc"
      }
    ]
  }
]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "product-images.json")
			if err := os.WriteFile(f, []byte(tc.json+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("bash", "-c", `. ./common.sh && images_object_sha256 "$1" g19pkg128 amd64`, "bash", f).Output()
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
