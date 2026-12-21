# shellcheck shell=bash disable=SC2034 # sourced: the values are used by the scripts that source it
# Copyright 2026 The Inspektor Gadget authors
# SPDX-License-Identifier: Apache-2.0
#
# Settings of the product object-load run, sourced by host.sh and guest.sh
# (and shipped in the bundle). Nothing here names a kernel: the run takes the
# test machine's own kernel.

# The product profile (one CO-RE object and one image).
PRODUCT_LOAD_ALL_PROFILES="128"
# The profile that also runs the ftrace negative.
PRODUCT_LOAD_FTRACE_PROFILE=128
product_object() { echo "g19pkg$1.bpf.o"; }           # profile
product_image() { echo "local/shared-product:pkg$1"; } # profile (the layout builder's reference)

# PRODUCT_LOAD_ARCH (default amd64) is the test machine's architecture: the
# bundle carries that architecture's objects, images and binaries.
# PRODUCT_LOAD_PROFILES (default: every profile) selects the profiles of the
# Ready, restart and negatives steps; it must include the ftrace profile.
product_require_profiles() {
	PRODUCT_LOAD_ARCH=${PRODUCT_LOAD_ARCH:-amd64}
	case $PRODUCT_LOAD_ARCH in amd64 | arm64) ;; *) echo "PRODUCT_LOAD_ARCH: want amd64 or arm64, not $PRODUCT_LOAD_ARCH" >&2; return 1 ;; esac
	PRODUCT_LOAD_PROFILES=${PRODUCT_LOAD_PROFILES:-$PRODUCT_LOAD_ALL_PROFILES}
	local p
	for p in $PRODUCT_LOAD_PROFILES; do
		[[ " $PRODUCT_LOAD_ALL_PROFILES " == *" $p "* ]] || { echo "PRODUCT_LOAD_PROFILES: unknown profile $p" >&2; return 1; }
	done
	[[ " $PRODUCT_LOAD_PROFILES " == *" $PRODUCT_LOAD_FTRACE_PROFILE "* ]] || { echo "PRODUCT_LOAD_PROFILES must include $PRODUCT_LOAD_FTRACE_PROFILE (the ftrace negative)" >&2; return 1; }
}

# images_object_sha256 JSON PROFILE ARCH prints the objectSha256 that
# cmd/productimages -json recorded for PROFILE and ARCH (nothing when there is
# not exactly one). The file is the indented json.MarshalIndent output, one
# key per line, so no JSON tool is needed. Each object boundary clears the
# keys read inside it: an image's profile at depth 1, a platform's arch at
# every depth.
images_object_sha256() {
	awk -v p="$2" -v a="$3" '
		function value() { v = $0; sub(/^[^:]*: *"/, "", v); sub(/".*$/, "", v); return v }
		/\{ *$/ { depth++; arch = ""; if (depth == 1) profile = "" }
		/^ *\},? *$/ { depth--; arch = ""; if (depth == 0) profile = "" }
		/^ *"profile": / { profile = value() }
		/^ *"arch": / { arch = value() }
		/^ *"objectSha256": / && profile == p && arch == a { sum = value(); n++ }
		END { if (n == 1 && length(sum) == 64 && sum ~ /^[0-9a-f]+$/) print sum }' "$1"
}
