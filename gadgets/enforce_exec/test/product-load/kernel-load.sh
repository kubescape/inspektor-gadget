#!/usr/bin/env bash
# Copyright 2026 The Inspektor Gadget authors
# SPDX-License-Identifier: Apache-2.0
#
# Loads (never attaches) every product object of this machine's architecture
# into the running kernel and reports the verified instruction count of the
# largest program. Runs as root on the kernel under test (CI: inside a vimto
# VM; see test-enforce-exec-product-load in .github/workflows/inspektor-gadget.yml).
#
#   kernel-load.sh <objects-dir> <images.json> <verdict-load> <kernel> [<summary.md>]
#
#   <objects-dir>   build-product.sh output: <objects-dir>/<arch>/g19pkg<N>.bpf.o
#   <images.json>   cmd/productimages -json output of the same build: the
#                   objectSha256 of each profile and architecture
#   <verdict-load>  the verdict-load binary of this architecture
#   <kernel>        expected kernel major.minor (e.g. 6.18); uname -r must match
#   <summary.md>    optional: a Markdown summary is appended to it
#
# Red (exit 1) when an object is missing or is not the one <images.json>
# records (so the load proves the object the images carry), when the kernel
# verifier rejects the object, a program or its BTF ("FAIL <object>: rejected
# by the kernel verifier": verdict-load
# exits 3 with its VERIFIER-REJECT line), when the kernel's BTF has no attach
# target of a program ("FAIL <object>: rejected by the kernel BTF":
# verdict-load exits 4 with a TARGET-MISSING line per program), when the
# load fails for any other
# reason ("FAIL <object>: load error": the kernel judged nothing), when a
# loaded program reports no verified instruction count,
# when the summary cannot be written (exit 2),
# when the largest program verifies more than KERNEL_LOAD_MAX_INSNS
# instructions (default 900000, 90% of the limit; lowered only to test the
# gate), when a load takes longer than KERNEL_LOAD_TIMEOUT seconds (default
# 300), or when the kernel is not the expected one.
set -uo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=common.sh
. "$HERE/common.sh"
# The verifier's per-program limit (BPF_COMPLEXITY_LIMIT_INSNS).
LIMIT=1000000
MAX_INSNS=${KERNEL_LOAD_MAX_INSNS:-900000}
LOAD_TIMEOUT=${KERNEL_LOAD_TIMEOUT:-300}

die() { echo "kernel-load.sh: $*" >&2; exit 2; }
[[ $# == 4 || $# == 5 ]] || die "usage: kernel-load.sh <objects-dir> <images.json> <verdict-load> <kernel> [<summary.md>]"
OBJS=$1 IMAGES=$2 VL=$3 WANT=$4 SUMMARY=${5:-/dev/null}
[[ -r $IMAGES ]] || die "no images.json at $IMAGES"
[[ $(id -u) == 0 ]] || die "must run as root"
[[ -x $VL ]] || die "no verdict-load at $VL"
[[ $MAX_INSNS =~ ^[1-9][0-9]*$ ]] || die "KERNEL_LOAD_MAX_INSNS must be a positive integer, not '$MAX_INSNS'"
[[ $LOAD_TIMEOUT =~ ^[1-9][0-9]*$ ]] || die "KERNEL_LOAD_TIMEOUT must be a positive integer, not '$LOAD_TIMEOUT'"
case $(uname -m) in x86_64) ARCH=amd64 ;; aarch64) ARCH=arm64 ;; *) die "unsupported machine $(uname -m)" ;; esac
REL=$(uname -r)
[[ $REL == "$WANT" || $REL == "$WANT".* ]] || die "kernel $REL is not $WANT"

fail=0 max=0 maxprog='' maxobj='' rows=''
for p in $PRODUCT_LOAD_ALL_PROFILES; do
	o=$(product_object "$p")
	f=$OBJS/$ARCH/$o
	pin=$(images_object_sha256 "$IMAGES" "g19pkg$p" "$ARCH")
	sum=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
	if [[ -z $pin || $sum != "$pin" ]]; then
		echo "FAIL $o: sha256 '${sum:-missing}' is not the recorded '${pin:-none}' of $IMAGES; not loaded"
		rows+="| $o | not loaded: object is not the one the images carry | |"$'\n'
		fail=1
		continue
	fi
	echo "LOAD $o (timeout ${LOAD_TIMEOUT}s)"
	# A hung load fails here with a FAIL line instead of running into the job timeout.
	out=$(timeout -k 10 "$LOAD_TIMEOUT" "$VL" -run-isolated -object "$f" 2>&1)
	rc=$?
	printf '%s\n' "$out" | grep -v '^spec program '
	if ((rc == 124 || rc == 137)); then
		echo "FAIL $o: load did not finish in ${LOAD_TIMEOUT}s (exit $rc)"
		rows+="| $o | timed out after ${LOAD_TIMEOUT}s | |"$'\n'
		fail=1
		continue
	fi
	nspec=$(awk '$1 == "spec" && $2 == "program"' <<<"$out" | wc -l)
	nloaded=$(awk '$1 == "loaded"' <<<"$out" | wc -l)
	# loaded <name> verified_insns=<n>, largest first: only a positive
	# integer is a count (a missing, malformed or 0 one is unknown).
	top=$(awk '$1 == "loaded" && $3 ~ /^verified_insns=[1-9][0-9]*$/ { sub("verified_insns=", "", $3); print $3, $2 }' <<<"$out" | sort -rn)
	ncounted=$(grep -c . <<<"$top")
	# Only verdict-load's verifier result is a kernel rejection; any other
	# failure (no object, no spec, memlock, a loader that never ran) is not.
	# The kernel's BTF has no attach target of a program: it cannot run
	# the object (verdict-load checks the targets in name order before the
	# load, so this result does not depend on the load order).
	if [[ $rc == 4 && $nspec != 0 ]] && grep -q '^TARGET-MISSING ' <<<"$out"; then
		echo "FAIL $o: rejected by the kernel BTF: no attach target for $(grep '^TARGET-MISSING ' <<<"$out" | awk '{print $2 " (" $3 " " $4 ")"}' | paste -sd, -)"
		rows+="| $o | rejected by the kernel BTF: no attach target ($(grep -c '^TARGET-MISSING ' <<<"$out") programs) | |"$'\n'
		fail=1
		continue
	fi
	if [[ $rc == 3 && $nspec != 0 ]] && grep -q '^VERIFIER-REJECT ' <<<"$out"; then
		echo "FAIL $o: rejected by the kernel verifier ($nloaded of $nspec programs loaded)"
		rows+="| $o | rejected by the kernel verifier: $(grep -m1 'load failed' <<<"$out" | tr '|' '/' | cut -c1-200) | |"$'\n'
		fail=1
		continue
	fi
	if [[ $rc != 0 || $nspec == 0 || $nloaded != "$nspec" ]] || ! grep -q '^PASS:' <<<"$out"; then
		echo "FAIL $o: load error (exit $rc, $nloaded of $nspec programs loaded)"
		rows+="| $o | load error (exit $rc): $(grep -m1 -E 'load failed|^FAIL' <<<"$out" | tr '|' '/' | cut -c1-200) | |"$'\n'
		fail=1
		continue
	fi
	# A loaded program always has a count on a supported kernel.
	if [[ $ncounted != "$nloaded" ]]; then
		echo "FAIL $o: $((nloaded - ncounted)) of $nloaded programs report no valid verified_insns count (count unknown)"
		rows+="| $o | loaded, but a program reports no verified instruction count | |"$'\n'
		fail=1
		continue
	fi
	read -r n name <<<"$top"
	echo "OK   $o: $nloaded programs loaded; largest $name verified_insns=$n"
	rows+="| $o | $nloaded programs loaded | $name: $n |"$'\n'
	if ((n > max)); then max=$n maxprog=$name maxobj=$o; fi
done

{
	echo "### Product objects on $ARCH $REL"
	echo
	echo "| Object | Load | Largest program (verified instructions) |"
	echo "|---|---|---|"
	printf '%s' "$rows"
	echo
	if ((max > 0)); then
		echo "Largest: \`$maxprog\` in $maxobj, $max of $LIMIT verified instructions ($((max * 100 / LIMIT))%)."
	fi
	echo
} >>"$SUMMARY" || die "cannot append the summary to $SUMMARY"
if ((max > 0)); then
	echo "LARGEST $ARCH $REL $maxobj $maxprog verified_insns=$max limit=$LIMIT ($((max * 100 / LIMIT))%) headroom-max=$MAX_INSNS"
fi
if ((max > MAX_INSNS)); then
	echo "FAIL headroom: $maxprog in $maxobj verifies $max instructions, more than $MAX_INSNS"
	echo "**Red:** \`$maxprog\` verifies $max instructions, more than the headroom maximum of $MAX_INSNS." >>"$SUMMARY" || die "cannot append the summary to $SUMMARY"
	fail=1
fi
if ((fail)); then
	echo "RESULT FAIL $ARCH $REL"
	exit 1
fi
echo "RESULT PASS $ARCH $REL: every product object loaded (load only; nothing attached or run)"
