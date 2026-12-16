#!/usr/bin/env bash
# Compile one public-API driver against three real revisions. The revisions only exchange
# synthetic snapshots and peer ciphertext; each invocation starts a fresh process.
set -euo pipefail
umask 077

root=$(git -C "$(dirname "$0")/../.." rev-parse --show-toplevel)
example=examples/cross_version_session_restore.rs
# The one part of the driver that differs between API generations.
events=examples/support/session_events.rs
old_events=examples/support/session_events_before_0_98.rs
candidate=$(git -C "$root" rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
ios=a0ad90892333b4267b4fe4b1a21862213c6e16aa
android=bb15989b1c9c47f7f3fbe571a4fa89fe4a719756

for rev in "$ios" "$android" "$candidate"; do
    if ! git -C "$root" cat-file -e "$rev^{commit}"; then
        echo "Missing revision $rev; fetch the history of main before running this test." >&2
        exit 1
    fi
done

work=$(mktemp -d "${TMPDIR:-/tmp}/construct-core-interop.XXXXXX")
cleanup() {
    for label in ios android candidate; do
        if [[ -d "$work/$label" ]]; then
            git -C "$root" worktree remove --force "$work/$label"
        fi
    done
    rm -rf -- "$work"
}
trap cleanup EXIT

# Reuse the CI target directory, but keep an independent executable from each build.
target=${CARGO_TARGET_DIR:-$root/target}
mkdir -p "$target"
export CARGO_TARGET_DIR
CARGO_TARGET_DIR=$(cd "$target" && pwd -P)
mkdir "$work/bin" "$work/snapshots"

build_and_write() {
    local label=$1 rev=$2 events_source=$3 checkout=$work/$1
    printf '\nBuilding %s at %s\n' "$label" "$rev"
    git -C "$root" worktree add --detach "$checkout" "$rev"
    cp "$root/$example" "$checkout/$example"
    mkdir -p "$checkout/${events%/*}"
    cp "$root/$events_source" "$checkout/$events"
    # build.rs gives GITHUB_SHA precedence over Git, including inside these worktrees.
    (cd "$checkout" && GITHUB_SHA="$rev" cargo build --locked --features mac,post-quantum \
        --jobs "${CARGO_BUILD_JOBS:-2}" --example cross_version_session_restore)
    cp "$CARGO_TARGET_DIR/debug/examples/cross_version_session_restore" "$work/bin/$label"
    local stamp
    stamp=$("$work/bin/$label" version)
    if [[ "$stamp" != CONSTRUCT_CORE_VERSION=*+"${rev:0:12}" ]]; then
        echo "Wrong executable for $label: $stamp (expected $rev)" >&2
        exit 1
    fi
    mkdir "$work/snapshots/$label"
    "$work/bin/$label" write "$work/snapshots/$label"
}

build_and_write ios "$ios" "$old_events"
build_and_write android "$android" "$old_events"
build_and_write candidate "$candidate" "$events"

status=0
check() {
    local writer=$1 reader=$2 direction=$3
    printf '\n%s: %s -> %s\n' "$direction" "$writer" "$reader"
    if "$work/bin/$reader" read "$work/snapshots/$writer"; then
        printf 'PASS %s -> %s\n' "$writer" "$reader"
    else
        printf 'FAIL %s -> %s\n' "$writer" "$reader" >&2
        status=1
    fi
}

check ios candidate upgrade
check candidate ios rollback
check android candidate upgrade
check candidate android rollback
exit "$status"
