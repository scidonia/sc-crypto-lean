#!/usr/bin/env bash
# Build and run both package controls, run the ffi extract consumer, and confirm the pure
# package rejects the ffi-only HKDF declaration. Run from the repository root in the dev shell:
#   nix develop path:$PWD -c bash tests/contracts/s1-pure/check.sh
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
pure_dir="$root/tests/contracts/s1-pure"
ffi_dir="$root/tests/contracts/s1-ffi"
expected="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

pure_control="$(cd "$pure_dir" && lake build pure-control >/dev/null && lake exe pure-control)"
if [ "$pure_control" != "PASS pure-control $expected" ]; then
  printf 'FAIL pure-control %s\n' "$pure_control"
  exit 1
fi
printf '%s\n' "$pure_control"

ffi_control="$(cd "$ffi_dir" && lake build s1-control >/dev/null && lake exe s1-control)"
if [ "$ffi_control" != "PASS ffi-control $expected" ]; then
  printf 'FAIL ffi-control %s\n' "$ffi_control"
  exit 1
fi
printf '%s\n' "$ffi_control"

if ! ffi_out="$(cd "$ffi_dir" && { lake build s1-extract >/dev/null && lake exe s1-extract; } 2>&1)"; then
  printf '%s\n' "$ffi_out"
  printf 'FAIL ffi-surface\n'
  exit 1
fi
printf '%s\n' "$ffi_out"
for case in hkdf-extract-rfc5869-case1 hkdf-extract-rfc5869-case2 hkdf-extract-rfc5869-case3; do
  if ! printf '%s\n' "$ffi_out" | grep -Fxq "PASS $case"; then
    printf 'FAIL ffi-surface %s\n' "$case"
    exit 1
  fi
done
printf 'PASS ffi-surface\n'

set +e
refuse_out="$(cd "$pure_dir" && lake build pure-refuse 2>&1)"
refuse_status=$?
set -e
if [ "$refuse_status" -eq 0 ]; then
  printf 'FAIL pure-refuse compiled unexpectedly\n'
  exit 1
fi
if ! printf '%s\n' "$refuse_out" | grep -Eqi '^.*(unknown identifier|unknown constant|unresolved).*hkdfExtract|^.*hkdfExtract.*(unknown identifier|unknown constant|unresolved).*$'; then
  printf 'FAIL pure-refuse diagnostic did not bind hkdfExtract to unknown/unresolved\n'
  printf '%s\n' "$refuse_out"
  exit 1
fi
printf 'PASS pure-refuse rejected hkdfExtract\n'
