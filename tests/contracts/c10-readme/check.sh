#!/usr/bin/env bash
# Assert the README's ffi-only packet-protection surface, pure package omission and
# side-channel posture, production package guidance, and absence of stale surface claims.
# Run from the repository root in the dev shell:
#   nix develop path:$PWD -c bash tests/contracts/c10-readme/check.sh
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
readme="$root/README.md"

if [ ! -f "$readme" ] || [ ! -r "$readme" ]; then
  printf 'setup failure: cannot read %s\n' "$readme" >&2
  exit 2
fi

# Split the README into blank-line-delimited blocks and normalize each block's runs of
# whitespace and newlines to single spaces, one normalized block per output line.
mapfile -t blocks < <(awk '
function emit(s) {
  gsub(/[[:space:]]+/, " ", s)
  sub(/^ /, "", s)
  sub(/ $/, "", s)
  if (s != "") print s
}
{
  if ($0 ~ /^[[:space:]]*$/) {
    if (block != "") {
      emit(block)
      block = ""
    }
  } else {
    if (block != "") block = block "\n" $0
    else block = $0
  }
}
END {
  if (block != "") emit(block)
}
' "$readme")

# Normalize the whole README to a single whitespace-collapsed string.
whole=$(awk '
{
  line = $0
  gsub(/[[:space:]]+/, " ", line)
  sub(/^ /, "", line)
  sub(/ $/, "", line)
  if (line != "") out = (out == "" ? line : out " " line)
}
END { print out }
' "$readme")

contains_literal() {
  local haystack=$1 needle=$2
  [[ "$haystack" == *"$needle"* ]]
}

block_contains() {
  local needle=$1 block
  for block in "${blocks[@]}"; do
    if contains_literal "$block" "$needle"; then
      return 0
    fi
  done
  return 1
}

failures=0

report() {
  local ok=$1 group=$2
  if [ "$ok" -eq 1 ]; then
    printf 'PASS %s\n' "$group"
  else
    printf 'FAIL %s\n' "$group"
    failures=$((failures + 1))
  fi
}

stale_phrases=(
  'with the same declarations'
  'two interchangeable packages'
  'only SHA-256 differs'
)

control='with the same declarations, two interchangeable packages, only SHA-256 differs'
control_ok=1
for phrase in "${stale_phrases[@]}"; do
  if ! contains_literal "$control" "$phrase"; then
    control_ok=0
  fi
done
report "$control_ok" readme-detector-controls

ffi_only_surface='`sc-crypto-ffi` is the only package that exposes the packet-protection primitives: HKDF-SHA256 (`hkdfExtract`, `hkdfExpand`, `hkdfExpandLabel`), AEAD (`AeadAlgorithm`, `aeadSeal`, `aeadOpen`), header-protection blocks (`aesEcbEncryptBlock`, `chacha20Block`), OS random bytes (`randomBytes`), and `CryptoError`. `sc-crypto-pure` omits those primitives and implements only the shared SHA-256, HMAC-SHA256, lowercase hex, and base64 declarations.'
if block_contains "$ffi_only_surface"; then
  report 1 readme-ffi-only-surface
else
  report 0 readme-ffi-only-surface
fi

pure_posture='`sc-crypto-pure` is not constant-time and is not formally verified.'
if block_contains "$pure_posture"; then
  report 1 readme-pure-side-channel-posture
else
  report 0 readme-pure-side-channel-posture
fi

production_use='Production packet protection uses the OpenSSL-backed `sc-crypto-ffi` package.'
if block_contains "$production_use"; then
  report 1 readme-production-uses-ffi
else
  report 0 readme-production-uses-ffi
fi

stale_absent=1
for phrase in "${stale_phrases[@]}"; do
  if contains_literal "$whole" "$phrase"; then
    stale_absent=0
  fi
done
report "$stale_absent" readme-stale-surface-claims-absent

if [ "$failures" -eq 0 ]; then
  printf 'readme-docs: all cases passed\n'
  exit 0
fi
printf 'readme-docs: %s failure(s)\n' "$failures"
exit 1
