#!/usr/bin/env bash
# Assert the repository gate output for the shared checks, ffi-only vector cases, and the
# pure/ffi differential. Run from the repository root in the dev shell:
#   nix develop path:$PWD -c bash tests/contracts/s5-gate/check.sh <gate|vectors|rfc9001>
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)

mode=${1:-}
case "$mode" in
  gate) first_group=s5-gate-pure-check ;;
  vectors) first_group=s5-vectors-rfc5869 ;;
  rfc9001) first_group=s5-rfc9001-initial-secrets-and-labels ;;
  *)
    printf 'usage: bash %s <gate|vectors|rfc9001>\n' "$0" >&2
    exit 2
    ;;
esac

set +e
gate_out="$(cd "$root" && bash "$root/tests/gate/run.sh" 2>&1)"
gate_status=$?
set -e

fail() {
  printf '%s\n' "$gate_out" >&2
  printf 'FAIL %s\n' "$1"
  exit 1
}

if [ "$gate_status" -ne 0 ]; then
  printf 'tests/gate/run.sh exited %s\n' "$gate_status" >&2
  fail "$first_group"
fi

fail_lines=$(printf '%s\n' "$gate_out" | grep -c '^FAIL ' || true)
if [ "$fail_lines" -ne 0 ]; then
  printf 'tests/gate/run.sh printed %s ^FAIL line(s)\n' "$fail_lines" >&2
  fail "$first_group"
fi

require_once() {
  local group=$1 line=$2 count
  count=$(printf '%s\n' "$gate_out" | grep -Fxc -- "$line" || true)
  if [ "$count" -ne 1 ]; then
    printf 'expected line exactly once: %s (found %s)\n' "$line" "${count:-0}" >&2
    fail "$group"
  fi
}

check_group() {
  local group=$1 line
  shift
  for line in "$@"; do
    require_once "$group" "$line"
  done
  printf 'PASS %s\n' "$group"
}

if [ "$mode" = gate ]; then
  awk_result=$(printf '%s\n' "$gate_out" | awk '
  BEGIN {
    n = split("sha256-empty sha256-abc sha256-two-block hmac-rfc4231-1 hmac-rfc4231-2 hmac-rfc4231-6 hmac-rfc4231-7 base64-empty base64-f base64-fo base64-foo base64-foob base64-fooba base64-foobar", names, " ")
    for (i = 1; i <= n; i++) shared["PASS " names[i]] = 1
    dn = split("0 1 55 56 63 64 65 119 120 127 128 129 1000", diffs, " ")
    for (i = 1; i <= dn; i++) diff_order[i] = "PASS differential length=" diffs[i]
    state = "before"
    failgroup = ""
    failreason = ""
    pure_seen = 0; pure_summary = 0
    ffi_seen = 0; ffi_summary = 0; ffi_vec_summary = 0
    diff_idx = 0; diff_agree = 0
  }
  function bad(group, reason) {
    if (failgroup == "") {
      failgroup = group
      failreason = reason
    }
  }
  {
    line = $0
    if (state == "before") {
      if (line == "== sc-crypto-pure") {
        state = "pure"
      } else if (line == "== sc-crypto-ffi") {
        bad("s5-gate-pure-check", "ffi section before pure section")
        state = "ffi"
      } else if (line in shared || line == "sc-crypto-check: all cases passed" || line == "sc-crypto-vectors: all cases passed" || line ~ /^PASS / || line ~ /^differential:/) {
        bad("s5-gate-pure-check", "package output before pure section")
      }
    } else if (state == "pure") {
      if (line == "== sc-crypto-pure") {
        bad("s5-gate-pure-check", "duplicate == sc-crypto-pure")
      } else if (line == "== sc-crypto-ffi") {
        if (pure_seen != 14) bad("s5-gate-pure-check", "missing shared PASS lines in pure section")
        if (pure_summary != 1) bad("s5-gate-pure-check", "missing check summary in pure section")
        state = "ffi"
      } else if (line in shared) {
        if (line in pure_count) bad("s5-gate-pure-check", "duplicate line " line)
        pure_count[line] = 1
        pure_seen++
        if (pure_summary > 0) bad("s5-gate-pure-check", "PASS line after pure check summary")
      } else if (line == "sc-crypto-check: all cases passed") {
        pure_summary++
        if (pure_summary > 1) bad("s5-gate-pure-check", "duplicate pure check summary")
        if (pure_seen != 14) bad("s5-gate-pure-check", "pure check summary before all shared PASS lines")
      } else if (line == "sc-crypto-vectors: all cases passed") {
        bad("s5-gate-pure-check", "vectors summary in pure section")
      } else if (line ~ /^PASS / || line ~ /^differential:/) {
        bad("s5-gate-pure-check", "unexpected output in pure section: " line)
      }
    } else if (state == "ffi") {
      if (line == "== sc-crypto-pure" || line == "== sc-crypto-ffi") {
        bad("s5-gate-ffi-check", "duplicate package section header")
      } else if (line ~ /^PASS differential/ || line ~ /^differential:/) {
        if (ffi_seen != 14 || ffi_summary != 1) {
          bad("s5-gate-ffi-check", "ffi section missing shared check output")
        } else if (ffi_vec_summary != 1) {
          bad("s5-gate-ffi-vectors", "ffi section missing sc-crypto-vectors summary")
        }
        state = "diff"
        if (line == "PASS differential length=0") {
          diff_idx = 1
        } else if (line ~ /^PASS differential/) {
          bad("s5-gate-differential", "first differential line is not length=0")
        } else if (line == "differential: pure and OpenSSL-backed SHA-256 agree") {
          bad("s5-gate-differential", "differential agreement before PASS lines")
        } else {
          bad("s5-gate-differential", "unexpected differential line " line)
        }
      } else if (line in shared) {
        if (line in ffi_count) bad("s5-gate-ffi-check", "duplicate line " line)
        ffi_count[line] = 1
        ffi_seen++
        if (ffi_summary > 0) bad("s5-gate-ffi-check", "shared PASS line after check summary")
        if (ffi_vec_summary > 0) bad("s5-gate-ffi-check", "shared PASS line after vectors summary")
      } else if (line == "sc-crypto-check: all cases passed") {
        ffi_summary++
        if (ffi_summary > 1) bad("s5-gate-ffi-check", "duplicate ffi check summary")
        if (ffi_seen != 14) bad("s5-gate-ffi-check", "ffi check summary before all shared PASS lines")
        if (ffi_vec_summary > 0) bad("s5-gate-ffi-check", "ffi check summary after vectors summary")
      } else if (line == "sc-crypto-vectors: all cases passed") {
        ffi_vec_summary++
        if (ffi_vec_summary > 1) bad("s5-gate-ffi-vectors", "duplicate vectors summary")
        if (ffi_summary != 1) bad("s5-gate-ffi-vectors", "vectors summary before check summary")
      } else if (line ~ /^PASS /) {
        if (ffi_summary != 1) bad("s5-gate-ffi-check", "vector PASS line before ffi check summary")
        if (ffi_vec_summary > 0) bad("s5-gate-ffi-vectors", "vector PASS line after vectors summary")
      } else if (line ~ /^differential:/) {
        bad("s5-gate-differential", "unexpected differential line " line)
      }
    } else if (state == "diff") {
      if (line == "== sc-crypto-pure" || line == "== sc-crypto-ffi") {
        bad("s5-gate-differential", "package section header after differential output")
      } else if (line ~ /^PASS differential/) {
        if (diff_idx >= 13) {
          bad("s5-gate-differential", "extra PASS differential line")
        } else if (line != diff_order[diff_idx + 1]) {
          bad("s5-gate-differential", "unexpected differential line " line)
        } else {
          diff_idx++
        }
      } else if (line ~ /^differential:/) {
        if (line == "differential: pure and OpenSSL-backed SHA-256 agree") {
          if (diff_agree > 0) bad("s5-gate-differential", "duplicate differential agreement")
          else if (diff_idx != 13) bad("s5-gate-differential", "differential agreement before all PASS lines")
          diff_agree++
        } else {
          bad("s5-gate-differential", "unexpected differential line " line)
        }
      } else if (line ~ /^PASS / || line in shared || line == "sc-crypto-check: all cases passed" || line == "sc-crypto-vectors: all cases passed") {
        bad("s5-gate-differential", "unexpected package output after differential start: " line)
      }
    }
  }
  END {
    if (state == "before") {
      bad("s5-gate-pure-check", "missing == sc-crypto-pure")
    } else if (state == "pure") {
      if (pure_seen != 14) bad("s5-gate-pure-check", "missing shared PASS lines in pure section")
      if (pure_summary != 1) bad("s5-gate-pure-check", "missing check summary in pure section")
      bad("s5-gate-ffi-check", "missing == sc-crypto-ffi")
    } else if (state == "ffi") {
      if (ffi_seen != 14 || ffi_summary != 1) bad("s5-gate-ffi-check", "missing ffi check output")
      if (ffi_vec_summary != 1) bad("s5-gate-ffi-vectors", "missing sc-crypto-vectors summary")
      bad("s5-gate-differential", "missing differential output")
    } else if (state == "diff") {
      if (diff_idx != 13) bad("s5-gate-differential", "missing differential PASS lines")
      if (diff_agree != 1) bad("s5-gate-differential", "missing differential agreement")
    }
    if (failgroup == "") {
      print ""
    } else {
      printf "%s\t%s\n", failgroup, failreason
    }
  }')

  if [ -n "$awk_result" ]; then
    awk_group=${awk_result%%$'\t'*}
    awk_reason=${awk_result#*$'\t'}
    printf 'gate assertion failed: %s\n' "$awk_reason" >&2
    fail "$awk_group"
  fi

  printf 'PASS s5-gate-pure-check\n'
  printf 'PASS s5-gate-ffi-check\n'
  printf 'PASS s5-gate-ffi-vectors\n'
  printf 'PASS s5-gate-differential\n'
  printf 's5-gate: all cases passed\n'
  exit 0
fi

if [ "$mode" = vectors ]; then
  rfc5869=(
    'PASS hkdf-extract-rfc5869-case1'
    'PASS hkdf-extract-rfc5869-case2'
    'PASS hkdf-extract-rfc5869-case3'
    'PASS hkdf-expand-rfc5869-case1'
    'PASS hkdf-expand-rfc5869-case2'
    'PASS hkdf-expand-rfc5869-case3'
    'PASS hkdf-expand-zero'
    'PASS hkdf-expand-max-8160'
    'PASS hkdf-expand-reject-8161'
    'PASS hkdf-expand-label-zero'
    'PASS hkdf-expand-label-max-8160'
    'PASS hkdf-expand-label-reject-8161'
    'PASS hkdf-expand-label-249'
    'PASS hkdf-expand-label-250-rejected'
    'PASS hkdf-expand-label-context-255'
    'PASS hkdf-expand-label-context-256-rejected'
    'PASS hkdf-expand-label-precedence-label'
    'PASS hkdf-expand-label-precedence-context'
  )
  rfc8439=(
    'PASS chacha20-block-rfc8439-2-3-2'
    'PASS aead-chacha20poly1305-rfc8439-2-8-2'
    'PASS aead-chacha20poly1305-empty'
  )
  nist=(
    'PASS aead-aes128gcm-nist-tc1'
    'PASS aead-aes128gcm-nist-tc2'
    'PASS aead-aes128gcm-nist-tc4'
    'PASS aead-aes256gcm-nist-tc13'
    'PASS aead-aes256gcm-nist-tc16'
  )
  fips=(
    'PASS aes-ecb-fips197-c1'
    'PASS aes-ecb-fips197-c3'
  )
  negative=(
    'PASS aes-ecb-invalid-key-lengths'
    'PASS aes-ecb-invalid-block-lengths'
    'PASS aes-ecb-precedence-key-before-block'
    'PASS chacha20-block-invalid-key-lengths'
    'PASS chacha20-block-invalid-nonce-lengths'
    'PASS chacha20-block-precedence-key-before-nonce'
  )
  for alg in aes128gcm aes256gcm chacha20poly1305; do
    negative+=(
      "PASS $alg-seal-baseline"
      "PASS $alg-seal-key-length"
      "PASS $alg-seal-nonce-length"
      "PASS $alg-open-key-length"
      "PASS $alg-open-nonce-length"
      "PASS $alg-open-short-ciphertext-empty"
      "PASS $alg-open-short-ciphertext-15"
      "PASS $alg-bad-tag"
      "PASS $alg-tampered-ciphertext"
      "PASS $alg-tampered-aad"
      "PASS $alg-precedence-key"
      "PASS $alg-precedence-nonce"
    )
  done
  rng=(
    'PASS random-zero-empty'
    'PASS random-length-1'
    'PASS random-length-32'
    'PASS random-over-limit'
  )

  check_group s5-vectors-rfc5869 "${rfc5869[@]}"
  check_group s5-vectors-rfc8439 "${rfc8439[@]}"
  check_group s5-vectors-nist-aes-gcm "${nist[@]}"
  check_group s5-vectors-fips197-aes-ecb "${fips[@]}"
  check_group s5-vectors-negative-cases "${negative[@]}"
  check_group s5-vectors-rng "${rng[@]}"
  require_once s5-vectors-rng 'sc-crypto-vectors: all cases passed'
  printf 's5-vectors: all cases passed\n'
  exit 0
fi

initial=(
  'PASS rfc9001-initial-secret'
  'PASS rfc9001-client-initial-secret'
  'PASS rfc9001-server-initial-secret'
  'PASS rfc9001-hkdf-label-client-in'
  'PASS rfc9001-hkdf-label-server-in'
  'PASS rfc9001-hkdf-label-quic-key'
  'PASS rfc9001-hkdf-label-quic-iv'
  'PASS rfc9001-hkdf-label-quic-hp'
  'PASS rfc9001-client-key'
  'PASS rfc9001-client-iv'
  'PASS rfc9001-client-hp'
  'PASS rfc9001-server-key'
  'PASS rfc9001-server-iv'
  'PASS rfc9001-server-hp'
)
a2=(
  'PASS rfc9001-a2-client-initial-nonce'
  'PASS rfc9001-a2-client-initial-seal'
  'PASS rfc9001-a2-client-initial-open'
  'PASS rfc9001-a2-client-initial-sample'
  'PASS rfc9001-a2-client-initial-mask'
  'PASS rfc9001-a2-client-initial-header'
  'PASS rfc9001-a2-client-initial-packet'
)
a3=(
  'PASS rfc9001-a3-server-initial-nonce'
  'PASS rfc9001-a3-server-initial-seal'
  'PASS rfc9001-a3-server-initial-open'
  'PASS rfc9001-a3-server-initial-sample'
  'PASS rfc9001-a3-server-initial-mask'
  'PASS rfc9001-a3-server-initial-header'
  'PASS rfc9001-a3-server-initial-packet'
)
a5=(
  'PASS rfc9001-a5-key'
  'PASS rfc9001-a5-iv'
  'PASS rfc9001-a5-hp'
  'PASS rfc9001-a5-ku'
  'PASS rfc9001-a5-nonce'
  'PASS rfc9001-a5-ciphertext'
  'PASS rfc9001-a5-open'
  'PASS rfc9001-a5-sample'
  'PASS rfc9001-a5-mask'
  'PASS rfc9001-a5-header'
  'PASS rfc9001-a5-packet'
)

check_group s5-rfc9001-initial-secrets-and-labels "${initial[@]}"
check_group s5-rfc9001-a2-client-initial "${a2[@]}"
check_group s5-rfc9001-a3-server-initial "${a3[@]}"
check_group s5-rfc9001-a5-short-header "${a5[@]}"
require_once s5-rfc9001-a5-short-header 'sc-crypto-vectors: all cases passed'
printf 's5-rfc9001: all cases passed\n'
