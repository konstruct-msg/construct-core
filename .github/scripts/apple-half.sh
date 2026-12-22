#!/usr/bin/env bash
# The part of a release that needs a Mac. CI's `build-ios` job and `scripts/release_from_mac.py` both
# call this, so what a Mac builds when GitHub has none to give is what CI would have built.
#
#   apple-half.sh libs     OUT   the slices of ConstructCore.xcframework, built and checked
#   apple-half.sh host     OUT   darwin-aarch64/: what Android's unit tests load on a Mac
#   apple-half.sh bindings OUT   the Swift bindings
#
# Run from the root of construct-core. OUT must be absolute.
set -euo pipefail

mode="${1:?libs | host | bindings}"
out="${2:?output directory}"
target_dir="${CARGO_TARGET_DIR:-target}"
version=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
commit="${GITHUB_SHA:-$(git rev-parse HEAD)}"
expected="CONSTRUCT_CORE_VERSION=${version}+${commit:0:12}"

fail() { echo "::error::$1"; exit 1; }
stamp_of() { strings -a "$1" | grep -o -m1 'CONSTRUCT_CORE_VERSION=.*' || true; }

# `cargo rustc --crate-type staticlib`, because with the manifest's three crate types cargo drops
# the profile's LTO (checked: one `-C lto=thin` per target); deployment floors, because C
# dependencies otherwise build for the machine's SDK.
build() {  # target features deployment-env
  local target="$1" features="$2" floor="$3" log
  log=$(mktemp)
  touch src/lib.rs
  env "$floor" cargo rustc --locked --lib --crate-type staticlib --release \
    --target "$target" --features "$features" -v > "$log" 2>&1 \
    || { tail -n 60 "$log"; exit 1; }
  grep -q -e '--crate-name construct_core .*-C lto=thin' "$log" \
    || fail "$target was linked without LTO"
  # The profile builds what encrypts for speed; without it media is sealed 17 times slower.
  grep -q -e '--crate-name construct_core .*-C opt-level=3' "$log" \
    || fail "$target was built for size, not speed"
  rm -f "$log"
  echo "built $target"
}

# What construct-apple checks after a local build, checked here on what ships: every architecture of
# every slice carries this build's stamp (the lock and the bindings are matched by it), exports VEIL
# (an app without it has no relay), and macOS objects are for the app's floor, not the machine's SDK
# (2026-11-25 an Intel slice came out "macOS 27.0").
check_slice() {  # slice library architectures
  local slice="$1" lib="$2" want="$3" archs arch thin stamp sym newer
  archs=$(lipo -archs "$lib" | tr ' ' '\n' | sort | xargs)
  [ "$archs" = "$want" ] || fail "$slice has [$archs], wants [$want]"
  for arch in $archs; do
    thin=$(mktemp)
    if lipo -info "$lib" | grep -q 'Non-fat'; then cp "$lib" "$thin"
    else lipo "$lib" -thin "$arch" -output "$thin"; fi
    stamp=$(stamp_of "$thin")
    [ "$stamp" = "$expected" ] || fail "$slice/$arch stamp is not this build (got '$stamp', want '$expected')"
    for sym in _veil_start _veil_stop _veil_front_ferry_fd; do
      LC_ALL=C grep -qa "$sym" "$thin" || fail "$slice/$arch lacks $sym"
    done
    if [ "$slice" = macos-arm64 ]; then
      newer=$(otool -l "$thin" | awk '/LC_BUILD_VERSION/{b=1} b&&/minos/{b=0; if ($2+0 > 15.0) print $2}' | sort -u | xargs)
      [ -z "$newer" ] || fail "$slice/$arch has objects for macOS $newer, above the 15.0 floor"
    fi
    rm -f "$thin"
    echo "$slice/$arch: $stamp"
  done
}

case "$mode" in
  libs)
    build aarch64-apple-ios      ios IPHONEOS_DEPLOYMENT_TARGET=18.0
    build aarch64-apple-ios-sim  ios IPHONEOS_DEPLOYMENT_TARGET=18.0
    build x86_64-apple-ios       ios IPHONEOS_DEPLOYMENT_TARGET=18.0
    build aarch64-apple-darwin   mac MACOSX_DEPLOYMENT_TARGET=15.0
    build x86_64-apple-darwin    mac MACOSX_DEPLOYMENT_TARGET=15.0
    mkdir -p "$out/ios-arm64" "$out/ios-arm64_x86_64-simulator" "$out/macos-arm64"
    cp "$target_dir/aarch64-apple-ios/release/libconstruct_core.a" "$out/ios-arm64/libconstruct_core.a"
    lipo -create "$target_dir/aarch64-apple-ios-sim/release/libconstruct_core.a" \
                 "$target_dir/x86_64-apple-ios/release/libconstruct_core.a" \
         -output "$out/ios-arm64_x86_64-simulator/libconstruct_core_sim.a"
    lipo -create "$target_dir/aarch64-apple-darwin/release/libconstruct_core.a" \
                 "$target_dir/x86_64-apple-darwin/release/libconstruct_core.a" \
         -output "$out/macos-arm64/libconstruct_core_mac.a"
    check_slice ios-arm64 "$out/ios-arm64/libconstruct_core.a" "arm64"
    check_slice ios-arm64_x86_64-simulator "$out/ios-arm64_x86_64-simulator/libconstruct_core_sim.a" "arm64 x86_64"
    check_slice macos-arm64 "$out/macos-arm64/libconstruct_core_mac.a" "arm64 x86_64"
    ;;
  host)
    # With the Android features, so it is the library the app ships for another CPU.
    cargo build --locked --release --features android --target aarch64-apple-darwin
    mkdir -p "$out/darwin-aarch64"
    cp "$target_dir/aarch64-apple-darwin/release/libconstruct_core.dylib" "$out/darwin-aarch64/"
    stamp=$(stamp_of "$out/darwin-aarch64/libconstruct_core.dylib")
    [ "$stamp" = "$expected" ] || fail "darwin-aarch64 host library stamp is not this build (got '$stamp', want '$expected')"
    echo "darwin-aarch64: $stamp"
    ;;
  bindings)
    uniffi-bindgen generate src/construct_core.udl --language swift --out-dir "$out"
    ;;
  *) fail "unknown mode $mode" ;;
esac
