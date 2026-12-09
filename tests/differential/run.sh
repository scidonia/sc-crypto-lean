#!/usr/bin/env bash
# Compare the pure and OpenSSL-backed packages over the same inputs.
#
# The two packages define the same module, so they cannot be imported into one program. Each
# build produces its own `sc-crypto-hash` probe; this script runs both and compares the printed
# SHA-256 and HMAC-SHA256 values. The lengths cover SHA-256 padding boundaries and an HMAC key
# longer than one block.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
pure="$root/packages/sc-crypto-pure"
ffi="$root/packages/sc-crypto-ffi"

(cd "$pure" && lake build sc-crypto-hash >/dev/null)
(cd "$ffi" && lake build sc-crypto-hash >/dev/null)

run() {
  local dir=$1 message=$2 key=$3
  (cd "$dir" && SC_CRYPTO_HMAC_KEY="$key" lake exe sc-crypto-hash "$message")
}

random_text() {
  local n=$1
  if [ "$n" -eq 0 ]; then
    printf ''
  else
    head -c $((n + 3)) /dev/urandom | base64 -w0 | head -c "$n"
  fi
}

failures=0
for n in 0 1 55 56 63 64 65 119 120 127 128 129 1000; do
  message=$(random_text "$n")
  key=$(random_text 200)
  a=$(run "$pure" "$message" "$key")
  b=$(run "$ffi" "$message" "$key")
  if [ "$a" != "$b" ]; then
    printf 'FAIL differential length=%s\n  pure: %s\n  ffi:  %s\n' "$n" "$a" "$b" >&2
    failures=$((failures + 1))
  else
    printf 'PASS differential length=%s\n' "$n"
  fi
done

if [ "$failures" -ne 0 ]; then
  printf 'differential: %s failure(s)\n' "$failures" >&2
  exit 1
fi
printf 'differential: pure and OpenSSL-backed SHA-256 agree\n'
