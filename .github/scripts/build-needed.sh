#!/bin/sh
#
# Does this CI run build the iOS and Android halves? Prints `true` or `false`, and why to stderr.
#
# A version is published once. A push to main whose version has a release already changed nothing a
# client can observe (AGENTS.md, Versioning), so there is nothing to build for the apps — and no
# macOS machine to wait for: #261, a refactoring, left main red because GitHub had none.
# A version whose release never came out has no tag, so the next push builds it.
#
#   build-needed.sh              reads EVENT and RELEASE_TAG, the manifest and origin's tags
#   build-needed.sh self-test

set -eu

# decide <event> <tag of the release event> <version> <origin's tags, one ref a line>
decide() {
    case "$1" in
    pull_request | workflow_dispatch) echo true ;;
    # A tag with `+` is a pinned release, published whole.
    release) case "$2" in *+*) echo false ;; *) echo true ;; esac ;;
    push) if printf '%s\n' "$4" | grep -qF "refs/tags/v$3+"; then echo false; else echo true; fi ;;
    *) echo "build-needed: unknown event '$1'" >&2; return 1 ;;
    esac
}

expect() {
    want=$1; shift
    got=$(decide "$@") || got=refused
    [ "$got" = "$want" ] || { echo "build-needed self-test: $* → $got, not $want" >&2; exit 1; }
}

if [ "${1:-}" = self-test ]; then
    tags='a1 refs/tags/v0.126.0+5513c3868603
b2 refs/tags/v0.12.1+aaaaaaaaaaaa
c3 refs/tags/v0.9.1'
    expect false push "" 0.126.0 "$tags"
    expect true push "" 0.127.0 "$tags"
    expect true push "" 0.126.1 "$tags"
    expect true push "" 0.12.0 "$tags"      # not 0.126.0, not 0.12.1
    expect true push "" 0.9.1 "$tags"       # a tag without a commit is no pinned release
    expect true push "" 0.126.0 ""
    expect true pull_request "" 0.126.0 "$tags"
    expect true workflow_dispatch "" 0.126.0 "$tags"
    expect true release v1.0.0 1.0.0 "$tags"
    expect false release v0.126.0+5513c3868603 0.126.0 "$tags"
    expect refused schedule "" 0.126.0 "$tags" 2>/dev/null
    echo "build-needed self-test: ok"
    exit 0
fi

cd "$(git rev-parse --show-toplevel)"
version=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
tags=$(git ls-remote --tags origin)
[ -n "$version" ] && [ -n "$tags" ] || { echo "build-needed: no version or no tags to compare" >&2; exit 1; }
answer=$(decide "$EVENT" "${RELEASE_TAG:-}" "$version" "$tags")
echo "$EVENT of $version: build = $answer" >&2
echo "$answer"
