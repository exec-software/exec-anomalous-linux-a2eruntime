#!/bin/sh
# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
# Compile the reference codecs directly. No Cargo downloads or workspace writes.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 ANOMALOUS_ROOT BUNDLE_DIR" >&2
    exit 2
fi
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
root=$(CDPATH='' cd -- "$1" && pwd -P)
bundle=$(CDPATH='' cd -- "$2" && pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/a2e-verify.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
for crate in anomalous-elf-adapter anomalous-native-runtime; do
    name=$(printf '%s' "$crate" | tr - _)
    src="$root/crates/${crate#anomalous-}/src/lib.rs"
    # Older Anomalous trees used the full package name as the directory.
    if [ ! -f "$src" ]; then
        src="$root/crates/$crate/src/lib.rs"
    fi
    rustc --edition 2024 --crate-name "$name" --crate-type rlib \
        "$src" -o "$tmp/lib$name.rlib"
done
rustc --edition 2024 "$here/verify_profile.rs" \
    --extern anomalous_elf_adapter="$tmp/libanomalous_elf_adapter.rlib" \
    --extern anomalous_native_runtime="$tmp/libanomalous_native_runtime.rlib" \
    -o "$tmp/verify-profile"
"$bundle/a2e" unpack "$bundle/antimatter-next.re" "$tmp/verified"
"$tmp/verify-profile" "$tmp/verified"
