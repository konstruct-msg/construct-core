#!/usr/bin/env bash
# Architecture gate (vault task 366): `deslop-please` against the debt recorded in
# .deslop-please.allow. It fails on two things:
#
#   1. a finding the allowlist does not name: a new module cycle, field leak,
#      shallow module, wide directory or long file;
#   2. an allowlist entry that no longer occurs. The linter itself passes then, but a
#      fixed entry left in the file would let the same finding come back unnoticed, so
#      the PR that fixes it also removes it (`deslop-please --update-allow`).
#
# Features are not optional here. Without them the linter never indexes the bindings,
# store or rules: the same tree then reports fewer findings than CI does.
#
# Why the baseline holds what it holds, and why the linter has no other configuration
# (its thresholds are constants; only exact keys can be allowed): vault
# todo/366-core-arhitekturnyy-linter-geyt-s-baseline.md.
#
# Needs: deslop-please $WANT (`cargo install deslop-please --version $WANT --locked`)
# and rust-analyzer of the pinned toolchain (`rustup component add rust-analyzer`).
set -euo pipefail

WANT=0.1.6
ALLOW=.deslop-please.allow
FEATURES=mac,post-quantum

cd "$(git rev-parse --show-toplevel)"

have=$(deslop-please --version 2>/dev/null | awk '{print $2}' || true)
if [ "$have" != "$WANT" ]; then
    echo "deslop-please $WANT required, found ${have:-none}:" >&2
    echo "  cargo install deslop-please --version $WANT --locked" >&2
    exit 1
fi
# rustup installs a `rust-analyzer` proxy even without the component; ask it to run.
if ! rust-analyzer --version >/dev/null 2>&1; then
    echo "rust-analyzer is not installed: rustup component add rust-analyzer" >&2
    exit 1
fi

# New findings: the linter exits non-zero and prints them.
deslop-please -F "$FEATURES" --allow "$ALLOW"

# Fixed findings still allowed. The index is cached, so this second run is quick.
fixed=$(deslop-please -F "$FEATURES" --allow "$ALLOW" --json |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["fixed_allowed"])')
if [ "$fixed" != "0" ]; then
    echo "$fixed entries in $ALLOW are fixed; remove them in this change:" >&2
    echo "  deslop-please -F $FEATURES --update-allow $ALLOW" >&2
    exit 1
fi
