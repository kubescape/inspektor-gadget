#!/usr/bin/env bash
# Copyright 2026 The Inspektor Gadget authors
# SPDX-License-Identifier: Apache-2.0
#
# Rotates every pin of the shared product objects and images after a change
# of their bytes (`make enforce-exec-product-pins`). On the host, with docker
# and Go:
#   1. builds the objects of both architectures twice in the pinned container
#      (build-product.sh, ENFORCE_EXEC_PRODUCT_ARCH=amd64 and arm64, into
#      OUTDIR/build1 and OUTDIR/build2) and requires identical bytes;
#   2. replaces each object pin (old sha256 -> new) in
#      testdata/shared_product_objects.tsv, testdata/shared_product_images.tsv,
#      kernel_matrix.go (sharedProductObjects), shared_product_oci.go
#      (sharedProductImagePins) and the README image table;
#   3. regenerates shared_product_manifest.go (internal/genproductmanifest);
#   4. packages the images (cmd/productimages), replaces each manifest and
#      index pin the same way, and packages them again: every image must then
#      be OK.
# The pins are replaced by value (the old value from the testdata rows), so
# the Go tables and the testdata stay in step; nothing else is rewritten.
# Review the diff, then run the unit tests (TestSharedProductObjectsMatchTestdata,
# TestSharedProductImagePinsMatchTestdata) and `make enforce-exec-product-images`.
#
# Usage: rotate-product-pins.sh OUTDIR    (a new or empty directory)
#   ENFORCE_EXEC_PRODUCT_IMAGE  the pinned build container (the Makefile's)
set -euo pipefail

[[ $# == 1 ]] || { echo "usage: $0 OUTDIR" >&2; exit 2; }
: "${ENFORCE_EXEC_PRODUCT_IMAGE:?set ENFORCE_EXEC_PRODUCT_IMAGE (make enforce-exec-product-pins does)}"
bpf=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$bpf/../../../.." && pwd)
fr=$repo/gadgets/enforce_exec/fullruntime
objects_tsv=$fr/testdata/shared_product_objects.tsv
images_tsv=$fr/testdata/shared_product_images.tsv
files=("$objects_tsv" "$images_tsv" "$fr/kernel_matrix.go" "$fr/shared_product_oci.go" "$fr/README.md")
arches=(amd64 arm64)
mkdir -p -- "$1"
out=$(cd -- "$1" && pwd)
[[ -z $(ls -A -- "$out") ]] || { echo "$out is not empty" >&2; exit 2; }

build() {
	mkdir -p -- "$1"
	docker run --rm -e ENFORCE_EXEC_PRODUCT_CONTAINER=1 \
		-v "$repo:/checkout:ro" -v "$1:/out" "$ENFORCE_EXEC_PRODUCT_IMAGE" bash -c '
		/checkout/gadgets/enforce_exec/fullruntime/bpf/install-product-toolchain.sh /tmp/debs >/dev/null &&
		for a in '"${arches[*]}"'; do
			mkdir -p /out/$a && ENFORCE_EXEC_PRODUCT_ARCH=$a /checkout/gadgets/enforce_exec/fullruntime/bpf/build-product.sh /out/$a || exit 1
		done && chown -R '"$(id -u):$(id -g)"' /out'
}

# replace OLD NEW: every occurrence of the pin value OLD in the pin files.
replace() {
	[[ $1 == "$2" ]] && return 0
	grep -qF -- "$1" "${files[@]}" || { echo "pin $1 not found" >&2; exit 1; }
	sed -i "s/$1/$2/g" -- "${files[@]}"
}

echo "== objects (twice)"
build "$out/build1"
build "$out/build2"
for a in "${arches[@]}"; do
	cmp -s <(cd -- "$out/build1/$a" && sha256sum -- *.bpf.o) <(cd -- "$out/build2/$a" && sha256sum -- *.bpf.o) ||
		{ echo "$a objects differ between two builds" >&2; exit 1; }
done
objects=$out/build1

echo "== object pins"
while IFS=$'\t' read -r profile arch old; do
	new=$(sha256sum -- "$objects/$arch/$profile.bpf.o" | cut -d' ' -f1)
	echo "$profile $arch $new"
	replace "$old" "$new"
done < <(grep -v '^#' -- "$objects_tsv" | grep .)

cd -- "$repo"
echo "== shared_product_manifest.go"
go run ./gadgets/enforce_exec/fullruntime/internal/genproductmanifest \
	-o "$fr/shared_product_manifest.go" -objects "$objects"

# images LAYOUT: productimages over the objects; its OK/FAIL lines on stdout.
images() {
	go run ./gadgets/enforce_exec/fullruntime/cmd/productimages \
		-objects "$objects" -layout "$1" -json "$1.json"
}

echo "== image pins"
images "$out/layout1" >"$out/images1.log" || true
cat -- "$out/images1.log"
[[ $(grep -c '^\(OK\|FAIL\) ' "$out/images1.log") == 1 ]] || { echo "productimages did not build the one image" >&2; exit 1; }
mapfile -t rows < <(grep -v '^#' -- "$images_tsv" | grep .)
# A line: OK|FAIL <image> manifests amd64 <m> arm64 <m> index <i>[,] ...
while read -r _ image _ a1 m1 a2 m2 _ index _; do
	[[ $a1 == amd64 && $a2 == arm64 ]] || { echo "unexpected productimages line for $image" >&2; exit 1; }
	index=${index%,}
	profile=${image#enforce-exec-shared:}
	for row in "${rows[@]}"; do
		IFS=$'\t' read -r p _ arch _ old_m old_i <<<"$row"
		[[ $p == "$profile" ]] || continue
		case $arch in
		amd64) replace "$old_m" "$m1" && replace "$old_i" "$index" ;;
		arm64) replace "$old_m" "$m2" ;;
		esac
	done
done <"$out/images1.log"

echo "== check"
images "$out/layout"
