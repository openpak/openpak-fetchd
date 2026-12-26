#!/bin/sh
# The Makefile participates in the updater source hash, so run this host check separately.
set -eu
cd "$(dirname "$0")/.."
dir=$(mktemp -d "${TMPDIR:-.}/fetchd-boot.XXXXXX")
trap 'rm -rf "$dir"' EXIT
cc -Itest/host -O1 -g -Wno-deprecated-declarations -fsanitize=address,undefined -fno-sanitize=shift \
    -o "$dir/boot_test" test/boot_test.c source/core.c source/ed25519.c source/nro.c
(cd "$dir" && ./boot_test)
