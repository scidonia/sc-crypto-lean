#!/usr/bin/env bash
# Build and run the RSA-SHA256 PKCS#1 v1.5 signing contract consumers. Run from the
# repository root in the dev shell:
#   nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh <mode>
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
dir="$root/tests/contracts/s6-ffi"
pure_dir="$root/tests/contracts/s6-pure"
expected_digest="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
passphrase="sc-crypto-lean-test-passphrase"

mode=${1:-}
case "$mode" in
  surface|vectors|malformed|wrong-shape|sign-failure|gate) ;;
  *)
    printf 'usage: bash %s <surface|vectors|malformed|wrong-shape|sign-failure|gate>\n' "$0" >&2
    exit 2
    ;;
esac

fail_group() {
  printf 'FAIL %s\n' "$1"
  exit 1
}

require_line_once() {
  local text=$1 line=$2 count
  count=$(printf '%s\n' "$text" | grep -Fxc -- "$line" || true)
  if [ "$count" -ne 1 ]; then
    printf 'expected line exactly once: %s (found %s)\n' "$line" "${count:-0}" >&2
    return 1
  fi
}

check_expected_output() {
  local text=$1
  shift
  if printf '%s\n' "$text" | grep -q '^FAIL '; then
    printf 'output contained a FAIL line\n' >&2
    return 1
  fi
  local line
  for line in "$@"; do
    require_line_once "$text" "$line" || return 1
  done
  return 0
}

if [ "$mode" = surface ]; then
  set +e
  ffi_build_out="$(cd "$dir" && lake build s6-ffi-control 2>&1)"
  ffi_build_status=$?
  set -e
  if [ "$ffi_build_status" -ne 0 ]; then
    printf '%s\n' "$ffi_build_out"
    fail_group rsa-surface
  fi
  if ! ffi_control_out="$(cd "$dir" && lake exe s6-ffi-control 2>&1)"; then
    printf '%s\n' "$ffi_control_out"
    fail_group rsa-surface
  fi
  if [ "$ffi_control_out" != "PASS s6-ffi-control $expected_digest" ]; then
    printf 'FAIL s6-ffi-control %s\n' "$ffi_control_out"
    exit 1
  fi
  printf '%s\n' "$ffi_control_out"

  set +e
  pure_build_out="$(cd "$pure_dir" && lake build s6-pure-control 2>&1)"
  pure_build_status=$?
  set -e
  if [ "$pure_build_status" -ne 0 ]; then
    printf '%s\n' "$pure_build_out"
    fail_group rsa-surface
  fi
  if ! pure_control_out="$(cd "$pure_dir" && lake exe s6-pure-control 2>&1)"; then
    printf '%s\n' "$pure_control_out"
    fail_group rsa-surface
  fi
  if [ "$pure_control_out" != "PASS s6-pure-control $expected_digest" ]; then
    printf 'FAIL s6-pure-control %s\n' "$pure_control_out"
    exit 1
  fi
  printf '%s\n' "$pure_control_out"

  set +e
  surface_build_out="$(cd "$dir" && lake build s6-surface 2>&1)"
  surface_build_status=$?
  set -e
  if [ "$surface_build_status" -ne 0 ]; then
    printf '%s\n' "$surface_build_out"
    fail_group rsa-surface
  fi
  set +e
  surface_out="$(cd "$dir" && lake exe s6-surface 2>&1)"
  surface_status=$?
  set -e
  printf '%s\n' "$surface_out"
  if [ "$surface_status" -ne 0 ] || [ "$surface_out" != "PASS rsa-surface" ]; then
    fail_group rsa-surface
  fi

  set +e
  refuse_out="$(cd "$pure_dir" && lake build s6-pure-refuse 2>&1)"
  refuse_status=$?
  set -e
  if [ "$refuse_status" -eq 0 ]; then
    printf 'FAIL s6-pure-refuse compiled unexpectedly\n'
    fail_group rsa-surface
  fi
  if ! printf '%s\n' "$refuse_out" | grep -Eqi '^.*(unknown identifier|unknown constant|unresolved).*rsaSignPkcs1v15Sha256|^.*rsaSignPkcs1v15Sha256.*(unknown identifier|unknown constant|unresolved).*$'; then
    printf 'FAIL s6-pure-refuse diagnostic did not bind rsaSignPkcs1v15Sha256 to unknown/unresolved\n' >&2
    printf '%s\n' "$refuse_out"
    fail_group rsa-surface
  fi
  printf 'PASS pure-refuse rejected rsaSignPkcs1v15Sha256\n'
  printf 's6-surface: all cases passed\n'
  exit 0
fi

if [ "$mode" = vectors ]; then
  set +e
  vectors_build_out="$(cd "$dir" && lake build s6-vectors 2>&1)"
  vectors_build_status=$?
  set -e
  if [ "$vectors_build_status" -ne 0 ]; then
    printf '%s\n' "$vectors_build_out"
    fail_group rsa-vectors
  fi
  set +e
  vectors_out="$(cd "$dir" && lake exe s6-vectors 2>&1)"
  vectors_status=$?
  set -e
  printf '%s\n' "$vectors_out"
  if [ "$vectors_status" -ne 0 ]; then
    fail_group rsa-vectors
  fi
  expected_vectors=(
    "PASS rsa-vector-jwt-ascii"
    "PASS rsa-vector-empty-message"
    "PASS rsa-vector-binary-message"
    "s6-vectors: all cases passed"
  )
  if ! check_expected_output "$vectors_out" "${expected_vectors[@]}"; then
    fail_group rsa-vectors
  fi
  line_count=$(printf '%s\n' "$vectors_out" | wc -l | tr -d ' ')
  if [ "$line_count" -ne 4 ]; then
    printf 'unexpected output line count: %s\n' "$line_count" >&2
    fail_group rsa-vectors
  fi
  printf 'PASS vectors\n'
  exit 0
fi

if [ "$mode" = malformed ]; then
  set +e
  malformed_build_out="$(cd "$dir" && lake build s6-malformed 2>&1)"
  malformed_build_status=$?
  set -e
  if [ "$malformed_build_status" -ne 0 ]; then
    printf '%s\n' "$malformed_build_out"
    fail_group malformed
  fi
  set +e
  pass_out="$(printf '%s\n' "$passphrase" | (cd "$dir" && timeout 60 lake exe s6-malformed) 2>&1)"
  pass_status=$?
  empty_out="$( (cd "$dir" && timeout 60 lake exe s6-malformed < /dev/null) 2>&1 )"
  empty_status=$?
  set -e
  printf '%s\n' "$pass_out"
  expected_malformed=(
    "PASS rsa-malformed-empty"
    "PASS rsa-malformed-garbage"
    "PASS rsa-malformed-truncated"
    "PASS rsa-malformed-invalid-body"
    "PASS rsa-malformed-encrypted-no-prompt-sentinel"
    "s6-malformed: all cases passed"
  )
  if [ "$pass_status" -ne 0 ] || ! check_expected_output "$pass_out" "${expected_malformed[@]}"; then
    printf 'passphrase-stdin invocation failed\n' >&2
    fail_group malformed
  fi
  if [ "$empty_status" -ne 0 ] || ! check_expected_output "$empty_out" "${expected_malformed[@]}"; then
    printf 'empty-stdin invocation failed\n' >&2
    printf '%s\n' "$empty_out" >&2
    fail_group malformed
  fi
  printf 'PASS malformed\n'
  exit 0
fi

if [ "$mode" = wrong-shape ]; then
  set +e
  wrong_build_out="$(cd "$dir" && lake build s6-wrong-shape 2>&1)"
  wrong_build_status=$?
  set -e
  if [ "$wrong_build_status" -ne 0 ]; then
    printf '%s\n' "$wrong_build_out"
    fail_group wrong-shape
  fi
  set +e
  wrong_out="$(cd "$dir" && lake exe s6-wrong-shape 2>&1)"
  wrong_status=$?
  set -e
  printf '%s\n' "$wrong_out"
  if [ "$wrong_status" -ne 0 ]; then
    fail_group wrong-shape
  fi
  expected_wrong=(
    "PASS rsa-wrong-shape-ec"
    "PASS rsa-wrong-shape-rsa-pss"
    "s6-wrong-shape: all cases passed"
  )
  if ! check_expected_output "$wrong_out" "${expected_wrong[@]}"; then
    fail_group wrong-shape
  fi
  printf 'PASS wrong-shape\n'
  exit 0
fi

if [ "$mode" = sign-failure ]; then
  set +e
  failure_build_out="$(cd "$dir" && lake build s6-sign-failure 2>&1)"
  failure_build_status=$?
  set -e
  if [ "$failure_build_status" -ne 0 ]; then
    printf '%s\n' "$failure_build_out"
    fail_group sign-failure
  fi
  set +e
  failure_out="$(cd "$dir" && lake exe s6-sign-failure 2>&1)"
  failure_status=$?
  set -e
  printf '%s\n' "$failure_out"
  if [ "$failure_status" -ne 0 ]; then
    fail_group sign-failure
  fi
  expected_failure=(
    "PASS rsa-sign-failure"
    "s6-sign-failure: all cases passed"
  )
  if ! check_expected_output "$failure_out" "${expected_failure[@]}"; then
    fail_group sign-failure
  fi
  printf 'PASS sign-failure\n'
  exit 0
fi

set +e
gate_out="$(cd "$root" && bash "$root/tests/gate/run.sh" 2>&1)"
gate_status=$?
set -e

gate_fail() {
  printf 'gate_status=%s\n' "$gate_status" >&2
  printf '%s\n' "$gate_out" >&2
  printf 'FAIL rsa-vectors\n'
  exit 1
}

if [ "$gate_status" -ne 0 ]; then
  gate_fail
fi
fail_lines=$(printf '%s\n' "$gate_out" | grep -c '^FAIL ' || true)
if [ "$fail_lines" -ne 0 ]; then
  gate_fail
fi

required_gate=(
  "PASS rsa-sign-pkcs1v15-sha256-jwt-message"
  "PASS rsa-sign-pkcs1v15-sha256-empty-message"
  "PASS rsa-sign-error-to-string"
  "PASS rsa-sign-malformed-empty"
  "PASS rsa-sign-malformed-garbage"
  "PASS rsa-sign-malformed-truncated"
  "PASS rsa-sign-malformed-encrypted-no-passphrase"
  "PASS rsa-sign-malformed-invalid-body"
  "PASS rsa-sign-ec-key-refused"
  "PASS rsa-sign-rsa-pss-key-refused"
  "PASS rsa-sign-signing-failure"
  "sc-crypto-vectors: all cases passed"
)
for line in "${required_gate[@]}"; do
  count=$(printf '%s\n' "$gate_out" | grep -Fxc -- "$line" || true)
  if [ "$count" -ne 1 ]; then
    printf 'expected line exactly once: %s (found %s)\n' "$line" "${count:-0}" >&2
    gate_fail
  fi
done
printf 'PASS rsa-vectors\n'
printf 's6-gate: all cases passed\n'
exit 0
