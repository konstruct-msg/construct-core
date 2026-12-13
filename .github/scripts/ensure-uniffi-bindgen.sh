#!/usr/bin/env bash
# The CI Cargo cache includes ~/.cargo/bin. Reuse the binary only for the pinned CLI version.
set -euo pipefail

expected="uniffi-bindgen ${UNIFFI_VERSION:?UNIFFI_VERSION is required}"
if [[ $(uniffi-bindgen --version 2>/dev/null || true) == "$expected" ]]; then
    printf 'Using cached %s\n' "$expected"
    exit 0
fi

cargo install uniffi --force --version "$UNIFFI_VERSION" --features cli --locked --quiet
actual=$(uniffi-bindgen --version)
if [[ "$actual" != "$expected" ]]; then
    printf 'Expected %s, got %s\n' "$expected" "$actual" >&2
    exit 1
fi
