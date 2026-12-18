#!/usr/bin/env bash
# The repository gate: build both packages, run the vector checks, and compare the two SHA-256
# paths over the same inputs. Run from the repository root in the dev shell:
#   nix develop path:$PWD -c tests/gate/run.sh
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

for package in sc-crypto-pure sc-crypto-ffi; do
  printf '== %s\n' "$package"
  (cd "$root/packages/$package" && lake build)
  (cd "$root/packages/$package" && lake build sc-crypto-check >/dev/null && lake exe sc-crypto-check)
  if [ "$package" = sc-crypto-ffi ]; then
    (cd "$root/packages/$package" && lake build sc-crypto-vectors >/dev/null && lake exe sc-crypto-vectors)
  fi
done

bash "$root/tests/differential/run.sh"
