#!/usr/bin/env bash
# Copyright 2026 The Inspektor Gadget authors
# SPDX-License-Identifier: Apache-2.0
#
# Builds the shared product object g19pkg128.bpf.o: ONE CO-RE
# object per profile for every kernel (compiled against one vmlinux.h,
# relocated at load), with the LSM-only exec outcome
# (ENFORCE_EXEC_D1_LSM_ONLY). With --check it compiles each object a second
# time and fails unless both builds are byte-identical (reproducible). No
# sha256 is recorded in the repository: consumers record the digests of the
# objects they ship.
#
# Usage: build-product.sh [--check] [OUTDIR]     (default OUTDIR: a temp dir)
#   ENFORCE_EXEC_PRODUCT_BINDINGS  measurement only: the binding count of the
#     profile (default 2, the product). Any other count builds g19pkg128b<N>
#     with every per-binding size scaled with it; never a product object.
#   ENFORCE_EXEC_PRODUCT_ARCH  amd64 (default) or arm64: the target of the
#           objects and its CO-RE header. The BPF bytecode does not
#           depend on the build host, so both are built on the same runner.
#   CLANG   the compiler (default clang-21). It must be the Debian package
#           clang-21 1:21.1.8-3~bpo13+2: its version string is in the
#           object (DW_AT_producer), so the objects of one commit are the
#           same wherever they are built.
#
# Run it in the pinned Debian trixie container, as the CI job
# test-enforce-exec-product-objects does (`make enforce-exec-product-objects`
# runs the same image and scripts with docker): install-product-toolchain.sh
# installs clang-21 and libbpf-dev 1:1.5.0-3 from one snapshot.debian.org
# timestamp, checked against product-toolchain-debs.sha256.
#
# This is the product subset of the qualification build (its scripts are
# not in this repository): the same flags, in the same order. Product
# objects only; the diagnostic twins and the negative builds of that build
# are not reproduced here.
#
# The CO-RE header (testdata/core-vmlinux/vmlinux.h.xz for amd64,
# vmlinux-arm64.h.xz for arm64) is `bpftool btf dump file <BTF> format c` of a
# 6.18 kernel BTF of that architecture (arm64: AL2023 6.18.62-127.181, BTF
# sha256 3eec36a8d3ef1714e6d67b258731f64f3bda3970aa4ad7357c37dc5f4ec9060c);
# only its types are used, every access is relocated at load. The sha256 of
# the decompressed header is checked below. bpftool v7.8.1 (the product-load
# bpftool) dumps the arm64 header, kfunc prototypes included.
set -euo pipefail

# Refuse to run on a host: the build creates the neutral directories below.
# Run it only in the pinned container (make enforce-exec-product-objects)
# or the CI job.
if [[ ! -e /.dockerenv && -z ${CI:-} && ${ENFORCE_EXEC_PRODUCT_CONTAINER:-} != 1 ]]; then
	echo "$0: run this in the pinned container or CI (or set ENFORCE_EXEC_PRODUCT_CONTAINER=1)" >&2
	exit 1
fi

# ---------------------------------------------------------------------------
# Neutral build paths. The objects carry, in DWARF and BTF, the
# absolute paths of the build: the repository (also the working directory)
# and the directory of the vmlinux.h. The BPF backend also copies
# each source line's text into .BTF, reading the file at that path, and the
# order of the BTF FWD types follows the real paths the compiler opens. So
# the compile always runs at these fixed real directories, never at the
# checkout path, and the objects are byte-identical wherever the checkout
# is. A missing directory is created (needs write access, as in the
# container) with a copy of the BPF sources or the header; an existing one
# must be this checkout, or a tree whose source directories are identical
# both ways (diff -r). Measured on Debian trixie: a symlink to another
# directory, or -fdebug-prefix-map from another checkout path, changed the
# FWD order in the objects, so prefix maps are not used.
CANON_REPO=/src/inspektor-gadget
CANON_BTF=/src/btf
# Fixed paths of the compile output (moved into place after each compile)
# and of the signal stack preload (see the heap layout note below).
CANON_OUT=/src/out
CANON_PRELOAD=/src/preload/sigstack.so
# ---------------------------------------------------------------------------
CLANG_VERSION='Debian clang version 21.1.8 (3~bpo13+2)'
LIBBPF_VERSION='1:1.5.0-3'

check=0
if [[ ${1:-} == --check ]]; then
	check=1
	shift
fi
[[ $# -le 1 ]] || { echo "usage: $0 [--check] [OUTDIR]" >&2; exit 2; }

bpf=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$bpf/../../../.." && pwd)
testdata=$repo/gadgets/enforce_exec/fullruntime/testdata
out=${1:-$(mktemp -d)}
for dir in "$CANON_OUT" "${CANON_PRELOAD%/*}"; do
	[[ $(realpath -m -- "$out")/ != "$dir/"* ]] ||
		{ echo "OUTDIR $out is inside $dir, this script's private staging directory" >&2; exit 2; }
done
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd)

clang=${CLANG:-clang-21}
version=$("$clang" --version | head -n1)
if [[ $version != "$CLANG_VERSION" ]]; then
	echo "$clang reports '$version'; the product objects need '$CLANG_VERSION' (install-product-toolchain.sh)" >&2
	exit 1
fi
# The libbpf headers (/usr/include/bpf) are part of the input.
libbpf=$(dpkg-query -W -f='${Version}' libbpf-dev 2>/dev/null) || libbpf=none
if [[ $libbpf != "$LIBBPF_VERSION" ]]; then
	echo "libbpf-dev is '$libbpf'; the product objects need the Debian package libbpf-dev $LIBBPF_VERSION headers (install-product-toolchain.sh)" >&2
	exit 1
fi

# The one header of every object of an architecture. Its directory under
# CANON_BTF (6.18 for amd64, 6.18-arm64) is part of the object bytes (DWARF),
# so it stays fixed.
arch=${ENFORCE_EXEC_PRODUCT_ARCH:-amd64}
case $arch in
amd64)
	HEADER_KERNEL=6.18 HEADER_FILE=vmlinux.h.xz TARGET_ARCH=x86
	HEADER_SHA256=a6b003369e04fe8b0382f2704e64e0c0f71c211dd54a5b160f60de21bd00a4e2
	;;
arm64)
	HEADER_KERNEL=6.18-arm64 HEADER_FILE=vmlinux-arm64.h.xz TARGET_ARCH=arm64
	HEADER_SHA256=907512622dc4885f51526d070c815c38279277233df73cb45b7ce47ef81941ae
	;;
*) echo "ENFORCE_EXEC_PRODUCT_ARCH=$arch: want amd64 or arm64" >&2; exit 2 ;;
esac

P=-DENFORCE_EXEC_POOL_OPAQUE_
# The product base and its default profile, overridden below.
BASE=(
	"${P}REAL_POLICY_VERDICT_CANDIDATE=1" "${P}REAL_STAGE_BEGIN_DIAGNOSTIC=1" "${P}REAL_RULE_WINDOW_DIAGNOSTIC=1" "${P}SUCCESSFUL_BIRTH_DIAGNOSTIC=1"
	"${P}FAILURE_SOURCE_COMPLETION_DIAGNOSTIC=1" "${P}SUCCESS_SOURCE_COMPLETION_DIAGNOSTIC=1"
	"${P}REAL_POLICY_BRIDGE_CANDIDATE=1" "${P}TERMINAL_RACE_DIAGNOSTIC=1"
	"${P}READER_BEGIN_PROBE=1" "${P}READER_LIFECYCLE_PROBE=1" "${P}WORK_READER_CATALOGUE_CANDIDATE=1" "${P}WORK_COMPLETION_PROBE=1"
	"${P}FAILURE_FINAL_RETURN_PROBE=1"
	-DSE_PROFILE_BINDINGS=2 -DSE_PROFILE_TASKS=256 -DSE_PROFILE_SCRATCH=64 -DSE_PROFILE_TASK_QUOTA=128 -DSE_PROFILE_SCRATCH_QUOTA=32
	-DSE_PROFILE_ACCEPTED_UIDS=8 -DSE_PROFILE_INODE_FACTS=2 -DSE_PROFILE_INODE_QUOTA=1 -DSE_PROFILE_IMAGES=2 -DSE_PROFILE_IMAGE_QUOTA=1
	-DSE_PROFILE_SLOTS_256=4 -DSE_PROFILE_SLOTS_1024=0 -DSE_PROFILE_SLOTS_4096=0 -DSE_PROFILE_SLOTS_16384=0
)
# The product extras (source capsule, eval-WORK witness, fail-closed rate,
# reap events, credit at exit, synchronous WORK and TASK return, 8192 exit
# tombstones, product publisher with the image geometry, native config gate,
# interpreter continuation, D1 LSM-only).
PKG=(
	"${P}SOURCE_CAPSULE_CANDIDATE=1" "${P}EVAL_WORK_WITNESS_DIAGNOSTIC=1" "${P}FAIL_CLOSED_RATE_CANDIDATE=1"
	"${P}REAP_EVENTS_CANDIDATE=1" "${P}EXIT_CREDIT_CANDIDATE=1"
	"${P}WORK_SYNC_RETURN_CANDIDATE=1" "${P}TASK_SYNC_RETURN_CANDIDATE=1" -DSE_PROFILE_EXIT_TOMBSTONES=8192
	"${P}PRODUCT_PUBLISHER_CANDIDATE=1" -USE_PROFILE_IMAGES -DSE_PROFILE_IMAGES=256 -USE_PROFILE_IMAGE_QUOTA -DSE_PROFILE_IMAGE_QUOTA=128
	"${P}NATIVE_CONFIG_GATE_CANDIDATE=1" "${P}INTERP_CONTINUATION_CANDIDATE=1"
	# Stage 1 (D1): LSM-only exec outcome, no failure-frame kprobe,
	# kretprobe, fentry or fexit; the kernel witness map d1_witness.
	-DENFORCE_EXEC_D1_LSM_ONLY=1
)
nbind=${ENFORCE_EXEC_PRODUCT_BINDINGS:-2}
[[ $nbind =~ ^[1-9][0-9]*$ ]] || { echo "ENFORCE_EXEC_PRODUCT_BINDINGS=$nbind: want a positive count" >&2; exit 2; }
suffix=
if [[ $nbind != 2 ]]; then
	# Per binding as the product: 1 inode fact, 4 accepted UIDs, 128 image
	# roots, 2 policy objects, 4096 exit tombstones.
	PKG+=(-USE_PROFILE_BINDINGS "-DSE_PROFILE_BINDINGS=$nbind"
		-USE_PROFILE_INODE_FACTS "-DSE_PROFILE_INODE_FACTS=$nbind"
		-USE_PROFILE_ACCEPTED_UIDS "-DSE_PROFILE_ACCEPTED_UIDS=$((4 * nbind))"
		-USE_PROFILE_IMAGES "-DSE_PROFILE_IMAGES=$((128 * nbind))"
		-USE_PROFILE_SLOTS_256 "-DSE_PROFILE_SLOTS_256=$((2 * nbind))"
		-USE_PROFILE_EXIT_TOMBSTONES "-DSE_PROFILE_EXIT_TOMBSTONES=$((4096 * nbind))")
	suffix=b$nbind
fi
# q TASK WORK: the per-binding quota profile.
q() {
	echo "-USE_PROFILE_TASKS -DSE_PROFILE_TASKS=$((nbind * $1)) -USE_PROFILE_TASK_QUOTA -DSE_PROFILE_TASK_QUOTA=$1" \
		"-USE_PROFILE_SCRATCH -DSE_PROFILE_SCRATCH=$((nbind * $2)) -USE_PROFILE_SCRATCH_QUOTA -DSE_PROFILE_SCRATCH_QUOTA=$2" \
		"-DSE_PROFILE_WORK_RETRIES=$(($2 < 16 ? $2 : 16))"
}
# The product profiles, in build order: name TASK WORK.
PROFILES=("g19pkg128$suffix 128 32")

# gadgets/common/root_barrier.h: the root barrier, included by the product
# source with a relative path.
SOURCES=(include gadgets/common/root_barrier.h gadgets/enforce_exec/full gadgets/enforce_exec/fullpolicy/bpf gadgets/enforce_exec/fullruntime/bpf)
if [[ ! -e $CANON_REPO ]]; then
	mkdir -p -- "$CANON_REPO"
	(cd -- "$repo" && tar -cf - "${SOURCES[@]}") | tar -xf - -C "$CANON_REPO"
fi
if [[ $(realpath -- "$CANON_REPO") != "$(realpath -- "$repo")" ]]; then
	# Another tree at the canonical path: its source directories must be
	# identical to ours, both ways.
	for dir in "${SOURCES[@]}"; do
		diff -rq -- "$repo/$dir" "$CANON_REPO/$dir" >&2 ||
			{ echo "$CANON_REPO/$dir differs from this checkout; build in the container" >&2; exit 1; }
	done
fi

# The build runs in the canonical repository root (BTF FWD order follows
# it): a logical cd, so PWD (which clang uses) is the canonical path.
cd -- "$CANON_REPO"
fail=0
kernel=$HEADER_KERNEL
header=$testdata/core-vmlinux/$HEADER_FILE
got=$(xz -dc -- "$header" | sha256sum | cut -d' ' -f1)
[[ $got == "$HEADER_SHA256" ]] || { echo "$header decompresses to sha256 $got, want $HEADER_SHA256" >&2; exit 1; }
if [[ ! -e $CANON_BTF/$kernel/vmlinux.h ]]; then
	mkdir -p -- "$CANON_BTF/$kernel" && xz -dc -- "$header" >"$CANON_BTF/$kernel/vmlinux.h"
fi
got=$(sha256sum "$CANON_BTF/$kernel/vmlinux.h" | cut -d' ' -f1)
[[ $got == "$HEADER_SHA256" ]] || { echo "$CANON_BTF/$kernel/vmlinux.h sha256 $got, want $HEADER_SHA256" >&2; exit 1; }
# Clang runs with address space randomization off (setarch -R): the BPF
# backend emits the BTF FWD types in the order of their metadata addresses
# (BTFDebug FixupDerivedTypes is keyed by pointer), so with randomization the
# FWD order, and the object bytes, can change from one build to the next.
# No fallback: without setarch -R the bytes are random again.
if ! setarch -R true 2>/dev/null; then
	echo "setarch -R fails (personality(ADDR_NO_RANDOMIZE) refused); run the container with --security-opt seccomp=unconfined" >&2
	exit 1
fi
# With randomization off the FWD order still follows the heap layout, so
# everything that moves the heap before the debug metadata is allocated is
# fixed too. Measured with this toolchain (arm64 objects):
#   - the -o path: its length changed the order, so every compile writes to
#     $CANON_OUT and the object is then moved into place;
#   - the environment: clang runs under env -i with a fixed environment, in
#     $CANON_REPO;
#   - the CPU: at start LLVM allocates its alternate signal stack with
#     MINSIGSTKSZ + 64 KiB bytes, and MINSIGSTKSZ is sysconf(_SC_MINSIGSTKSZ),
#     the kernel's AT_MINSIGSTKSZ, which grows with the CPU's xsave state
#     (AVX-512, AMX), so one build gave other FWD orders on other CPUs. A
#     preload built here pins sysconf(_SC_MINSIGSTKSZ) to 16384 and
#     sysconf(_SC_SIGSTKSZ) to 65536 for clang, larger than any CPU's
#     AT_MINSIGSTKSZ, so the signal stack is never smaller than the kernel
#     needs. It is never committed as a binary, and the build fails unless
#     clang's libLLVM binds sysconf to it.
# Both staging directories are private to this run: created here with an
# exclusive mkdir (an existing one, an artifact mount or the leftover of a
# killed run, is refused, never written into or removed), and at exit only
# the files this run wrote are removed, then the empty directories.
staged=()
# shellcheck disable=SC2317 # called by the EXIT trap
unstage() {
	local dir p
	for dir in "${staged[@]}"; do
		if [[ $dir == "$CANON_OUT" ]]; then
			for p in "${PROFILES[@]}"; do rm -f -- "$CANON_OUT/${p%% *}.bpf.o"; done
		else
			rm -f -- "$CANON_PRELOAD" "${CANON_PRELOAD%.so}.c"
		fi
		rmdir -- "$dir"
	done
}
trap unstage EXIT
for dir in "$CANON_OUT" "${CANON_PRELOAD%/*}"; do
	mkdir -p -- "${dir%/*}"
	mkdir -- "$dir" ||
		{ echo "$dir exists; it is this script's private staging directory (remove it if no build is running)" >&2; exit 1; }
	staged+=("$dir")
done
cat >"${CANON_PRELOAD%.so}.c" <<'PRELOAD'
#include <unistd.h>

extern long __sysconf(int name);

long sysconf(int name)
{
	if (name == _SC_MINSIGSTKSZ)
		return 16384;
	if (name == _SC_SIGSTKSZ)
		return 65536;
	return __sysconf(name);
}
PRELOAD
"$clang" -shared -fPIC -O2 -o "$CANON_PRELOAD" "${CANON_PRELOAD%.so}.c" ||
	{ echo "cannot build the signal stack preload $CANON_PRELOAD" >&2; exit 1; }
CLANG_ENV=(PATH=/usr/bin:/bin LANG=C PWD="$CANON_REPO" LD_PRELOAD="$CANON_PRELOAD")
# The loader's binding trace of a clang run in the build environment (a
# separate run: LD_DEBUG changes the environment).
bindings=$(env -i "${CLANG_ENV[@]}" LD_DEBUG=bindings setarch -R "$clang" --version 2>&1 >/dev/null) || true
if ! grep -qE "binding file [^ ]*/libLLVM[^ ]* \\[0\\] to $CANON_PRELOAD \\[0\\]: normal symbol .sysconf'" <<<"$bindings"; then
	echo "$clang does not bind sysconf to $CANON_PRELOAD (libLLVM not preloaded); the object bytes would depend on the CPU" >&2
	exit 1
fi
for profile in "${PROFILES[@]}"; do
	read -r name task work <<<"$profile"
	obj=$out/$name.bpf.o
	# A rebuilt object left by an earlier failed check would sit beside this
	# run's object; it is kept only when this run fails.
	rm -f -- "$out/$name.rebuilt.bpf.o"
	build() {
		# shellcheck disable=SC2046 # q prints separate flags
		env -i "${CLANG_ENV[@]}" setarch -R "$clang" -target bpf -O2 -g -D"__TARGET_ARCH_$TARGET_ARCH" \
			"${BASE[@]}" "${PKG[@]}" $(q "$task" "$work") \
			-Wno-missing-declarations -I "$CANON_BTF/$kernel" -I "$CANON_REPO/include" -I "$CANON_REPO/gadgets/enforce_exec/full" \
			-I "$CANON_REPO/gadgets/enforce_exec/fullpolicy/bpf" \
			-c "$CANON_REPO/gadgets/enforce_exec/fullruntime/bpf/opaque_real_owner_child_candidate.bpf.c" \
			-o "$CANON_OUT/$name.bpf.o" 2>"$obj.log" ||
			{ cat "$obj.log" >&2; echo "BUILD FAIL $name" >&2; exit 1; }
		mv -- "$CANON_OUT/$name.bpf.o" "$1"
	}
	build "$obj"
	# No build-host path may reach a published object.
	for path in /home/ /root/ "$repo/"; do
		[[ $path == "$CANON_REPO/" ]] && continue
		# A checkout whose path is a prefix of a canonical root (for
		# example one mounted at /src) matches the neutral paths
		# themselves; those are the intended paths, not a leak.
		[[ $path == "$repo/" && ("$CANON_REPO/" == "$repo/"* || "$CANON_BTF/" == "$repo/"*) ]] && continue
		if grep -qaF -- "$path" "$obj"; then
			echo "$name embeds the path $path; build at $CANON_REPO" >&2
			exit 1
		fi
	done
	sum=$(sha256sum "$obj" | cut -d' ' -f1)
	if [[ $check == 0 ]]; then
		echo "$sum  $obj"
		continue
	fi
	rebuild=$(mktemp -d)
	build "$rebuild/$name.bpf.o"
	again=$(sha256sum "$rebuild/$name.bpf.o" | cut -d' ' -f1)
	if [[ $sum == "$again" ]]; then
		rm -rf -- "$rebuild"
		echo "OK   $name $arch $sum"
	else
		# Kept next to the first object for a section diff.
		mv -- "$rebuild/$name.bpf.o" "$out/$name.rebuilt.bpf.o" && rm -rf -- "$rebuild"
		echo "FAIL $name $arch $sum, rebuilt $again (kept as $out/$name.rebuilt.bpf.o)"
		fail=1
	fi
done
exit $fail
