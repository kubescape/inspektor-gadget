#!/usr/bin/env bash
# Copyright 2026 The Inspektor Gadget authors
# SPDX-License-Identifier: Apache-2.0

# Exercise Docker's ignore rules without pulling an image or executing a binary.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/context/gadgets/enforce_exec" "$tmp/output"
cp "$root/Dockerfiles/ig.Dockerfile.dockerignore" "$tmp/context/.dockerignore"
printf 'FROM scratch\nCOPY . /\n' > "$tmp/context/Dockerfile"

# cmd/ig imports no gadget package: nothing under gadgets/ may enter the context.
cp -R "$root/gadgets/enforce_exec/fullpolicy" "$tmp/context/gadgets/enforce_exec/"

# These inputs must not enter the context.
excluded=(
    .git/context-sentinel
    .omx/context-sentinel
    .env
    gadgets/trace_exec/program.bpf.c
    gadgets/enforce_exec/full/program.bpf.c
    gadgets/enforce_exec/test/abi3-gatea/context-sentinel
    gadgets/enforce_exec/fullruntime/generated.o
    gadgets/enforce_exec/fullruntime/credentials.env
)
for path in "${excluded[@]}"; do
    mkdir -p "$tmp/context/$(dirname "$path")"
    printf 'must stay excluded\n' > "$tmp/context/$path"
done

docker buildx build --progress=plain --output "type=local,dest=$tmp/output" "$tmp/context"

test ! -e "$tmp/output/gadgets"
for path in "${excluded[@]}"; do
    test ! -e "$tmp/output/$path"
done
echo "ig Docker context excludes gadget sources and unrelated inputs"
