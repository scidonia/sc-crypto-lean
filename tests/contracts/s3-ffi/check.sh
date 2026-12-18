#!/usr/bin/env bash
# Build and run the control, build and run the header-protection surface consumer, and confirm
# the ffi package exposes no headerMask declaration. Run from the repository root in the dev
# shell:
#   nix develop path:$PWD -c bash tests/contracts/s3-ffi/check.sh
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
dir="$root/tests/contracts/s3-ffi"
expected="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

control_out="$(cd "$dir" && lake build s3-control >/dev/null && lake exe s3-control)"
if [ "$control_out" != "PASS s3-control $expected" ]; then
  printf 'FAIL s3-control %s\n' "$control_out"
  exit 1
fi
printf '%s\n' "$control_out"

set +e
surface_build_out="$(cd "$dir" && lake build s3-surface 2>&1)"
surface_build_status=$?
set -e
if [ "$surface_build_status" -ne 0 ]; then
  printf '%s\n' "$surface_build_out"
  printf 'FAIL header-protection-surface\n'
  exit 1
fi
if ! surface_out="$(cd "$dir" && lake exe s3-surface)"; then
  printf '%s\n' "$surface_out"
  printf 'FAIL header-protection-surface\n'
  exit 1
fi
printf '%s\n' "$surface_out"
if ! printf '%s\n' "$surface_out" | grep -Fxq "PASS header-protection-surface"; then
  printf 'FAIL header-protection-surface\n'
  exit 1
fi

set +e
refuse_out="$(cd "$dir" && lake build s3-refuse-headermask 2>&1)"
refuse_status=$?
set -e
if [ "$refuse_status" -eq 0 ]; then
  printf 'FAIL s3-refuse-headermask compiled unexpectedly\n'
  exit 1
fi
if ! printf '%s\n' "$refuse_out" | grep -Eqi '^.*(unknown identifier|unknown constant|unresolved).*headerMask|^.*headerMask.*(unknown identifier|unknown constant|unresolved).*$'; then
  printf 'FAIL s3-refuse-headermask diagnostic did not bind headerMask to unknown/unresolved\n'
  printf '%s\n' "$refuse_out"
  exit 1
fi
printf 'PASS s3-refuse-headermask rejected headerMask\n'
