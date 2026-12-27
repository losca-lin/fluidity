#!/bin/sh
# Builds and runs the host-side profile lookup test on macOS.
#
#   Scripts/test_profile_lookup.sh
#
# The test only needs Foundation and the C profile table, so it runs on the
# build host instead of a device. CI runs it before every build.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out=$(mktemp -t fluidity-profile-test)
trap 'rm -f "$out"' EXIT

clang -fobjc-arc -O0 -g \
    -Isources/krw \
    -framework Foundation \
    -o "$out" \
    Scripts/test_profile_lookup.m \
    sources/krw/target_profile.m

"$out"
