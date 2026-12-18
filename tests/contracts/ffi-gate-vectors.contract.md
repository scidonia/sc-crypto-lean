# Repository gate and ffi-only RFC 9001 vector pins

### GATE1 — repository gate builds both packages, runs shared checks and ffi-only vectors, and passes differential

**Actor:** A repository maintainer or CI job running the repository gate in the Nix dev shell.

**Boundary:** Process exit status and stdout/stderr of `tests/gate/run.sh` through
`tests/contracts/s5-gate/check.sh gate`.

**Given:** A checkout of the repository at the revision under test with
`tests/contracts/s5-gate/check.sh` present and the dev shell provided by
`nix develop path:$PWD`.

**When:** The maintainer runs
`nix develop path:$PWD -c bash tests/contracts/s5-gate/check.sh gate`.

**Then:** `tests/gate/run.sh` exits 0 and prints no line matching `^FAIL `; the script exits 0
printing `PASS s5-gate-pure-check`, `PASS s5-gate-ffi-check`,
`PASS s5-gate-ffi-vectors`, `PASS s5-gate-differential`, and
`s5-gate: all cases passed`. The script asserts on the captured gate output, in order:

1. A line exactly `== sc-crypto-pure`, followed (after any build output) by each of the 14
   exact lines `PASS sha256-empty`, `PASS sha256-abc`, `PASS sha256-two-block`,
   `PASS hmac-rfc4231-1`, `PASS hmac-rfc4231-2`, `PASS hmac-rfc4231-6`,
   `PASS hmac-rfc4231-7`, `PASS base64-empty`, `PASS base64-f`, `PASS base64-fo`,
   `PASS base64-foo`, `PASS base64-foob`, `PASS base64-fooba`, `PASS base64-foobar`, each
   exactly once within that section, followed by exactly one line
   `sc-crypto-check: all cases passed`.
2. A line exactly `== sc-crypto-ffi`, followed by the same 14 exact shared `PASS` lines each
   exactly once within that section, exactly one line `sc-crypto-check: all cases passed`,
   and exactly one line `sc-crypto-vectors: all cases passed`, in that section order.
3. After the ffi vector summary, the 13 exact lines `PASS differential length=0`,
   `PASS differential length=1`, `PASS differential length=55`,
   `PASS differential length=56`, `PASS differential length=63`,
   `PASS differential length=64`, `PASS differential length=65`,
   `PASS differential length=119`, `PASS differential length=120`,
   `PASS differential length=127`, `PASS differential length=128`,
   `PASS differential length=129`, `PASS differential length=1000` in exactly that order,
   followed by exactly one line `differential: pure and OpenSSL-backed SHA-256 agree`, with
   no extra `PASS differential` line.

Any nonzero gate exit, any `^FAIL ` line, any missing, duplicate, misordered, or
section-misplaced line prints the group's `FAIL` line and exits 1.

**Why:** The repository gate is the supported end-to-end check: it must build both packages,
keep the existing shared SHA-256/HMAC/base64 vectors and the pure/ffi differential green, and
run the new ffi-only packet-protection vector executable.

**Reachability:** `red`

**Base observation:** At base `1183ccc29997213aeccc631367b389e5e61ec031`,
`tests/gate/run.sh` exists and exits 0 with the `sc-crypto-pure` and `sc-crypto-ffi` shared
checks and the differential all passing, but it never builds or runs `sc-crypto-vectors`, so
the `== sc-crypto-ffi` section lacks `sc-crypto-vectors: all cases passed`; the script's own
ffi-vectors assertion fails. The absence of the new vector line is observed on the existing,
running gate process, not a compile or setup failure.

**Expected failure where red:** The focused command exits 1 printing
`FAIL s5-gate-ffi-vectors`.

**Mock shape:** None; the real local Nix dev shell, Lake/Lean, OpenSSL, and the unchanged
differential script are the platform under test.

**Paths:** `tests/contracts/ffi-gate-vectors.contract.md`,
`tests/contracts/s5-gate/check.sh`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s5-gate/check.sh gate
```

### VEC1 — gate pins published RFC 5869, RFC 8439, NIST AES-GCM, FIPS-197 vectors, RNG cases, and typed negative cases

**Actor:** A repository maintainer or CI job running the repository gate in the Nix dev shell.

**Boundary:** Process exit status and stdout/stderr of `tests/gate/run.sh` through
`tests/contracts/s5-gate/check.sh vectors`.

**Given:** A checkout of the repository at the revision under test with
`tests/contracts/s5-gate/check.sh` present and the dev shell provided by
`nix develop path:$PWD`.

**When:** The maintainer runs
`nix develop path:$PWD -c bash tests/contracts/s5-gate/check.sh vectors`.

**Then:** `tests/gate/run.sh` exits 0 and prints no line matching `^FAIL `; the script exits 0
printing `PASS s5-vectors-rfc5869`, `PASS s5-vectors-rfc8439`,
`PASS s5-vectors-nist-aes-gcm`, `PASS s5-vectors-fips197-aes-ecb`,
`PASS s5-vectors-negative-cases`, `PASS s5-vectors-rng`, and
`s5-vectors: all cases passed`. The script asserts that each of the following exact whole
lines appears exactly once in the captured gate output:

- RFC 5869 HKDF parent group (`PASS s5-vectors-rfc5869`): `PASS hkdf-extract-rfc5869-case1`,
  `PASS hkdf-extract-rfc5869-case2`, `PASS hkdf-extract-rfc5869-case3`,
  `PASS hkdf-expand-rfc5869-case1`, `PASS hkdf-expand-rfc5869-case2`,
  `PASS hkdf-expand-rfc5869-case3`, `PASS hkdf-expand-zero`,
  `PASS hkdf-expand-max-8160`, `PASS hkdf-expand-reject-8161`,
  `PASS hkdf-expand-label-zero`, `PASS hkdf-expand-label-max-8160`,
  `PASS hkdf-expand-label-reject-8161`, `PASS hkdf-expand-label-249`,
  `PASS hkdf-expand-label-250-rejected`, `PASS hkdf-expand-label-context-255`,
  `PASS hkdf-expand-label-context-256-rejected`,
  `PASS hkdf-expand-label-precedence-label`,
  `PASS hkdf-expand-label-precedence-context`.
- RFC 8439 ChaCha20/AEAD group (`PASS s5-vectors-rfc8439`):
  `PASS chacha20-block-rfc8439-2-3-2`, `PASS aead-chacha20poly1305-rfc8439-2-8-2`,
  `PASS aead-chacha20poly1305-empty`.
- NIST AES-GCM group (`PASS s5-vectors-nist-aes-gcm`): `PASS aead-aes128gcm-nist-tc1`,
  `PASS aead-aes128gcm-nist-tc2`, `PASS aead-aes128gcm-nist-tc4`,
  `PASS aead-aes256gcm-nist-tc13`, `PASS aead-aes256gcm-nist-tc16`.
- FIPS-197 AES-ECB group (`PASS s5-vectors-fips197-aes-ecb`):
  `PASS aes-ecb-fips197-c1`, `PASS aes-ecb-fips197-c3`.
- Typed negative/error-case group (`PASS s5-vectors-negative-cases`):
  `PASS aes-ecb-invalid-key-lengths`, `PASS aes-ecb-invalid-block-lengths`,
  `PASS aes-ecb-precedence-key-before-block`, `PASS chacha20-block-invalid-key-lengths`,
  `PASS chacha20-block-invalid-nonce-lengths`,
  `PASS chacha20-block-precedence-key-before-nonce`, plus for each `<alg>` in `aes128gcm`,
  `aes256gcm`, `chacha20poly1305`, the 12 exact lines `PASS <alg>-seal-baseline`,
  `PASS <alg>-seal-key-length`, `PASS <alg>-seal-nonce-length`,
  `PASS <alg>-open-key-length`, `PASS <alg>-open-nonce-length`,
  `PASS <alg>-open-short-ciphertext-empty`, `PASS <alg>-open-short-ciphertext-15`,
  `PASS <alg>-bad-tag`, `PASS <alg>-tampered-ciphertext`, `PASS <alg>-tampered-aad`,
  `PASS <alg>-precedence-key`, `PASS <alg>-precedence-nonce`.
- RNG group (`PASS s5-vectors-rng`): `PASS random-zero-empty`, `PASS random-length-1`,
  `PASS random-length-32`, `PASS random-over-limit`.

The script also asserts that the line `sc-crypto-vectors: all cases passed` appears exactly
once. Each group's `PASS s5-vectors-<group>` line is printed only after every expected line in
that group is present exactly once. Any nonzero gate exit, any `^FAIL ` line, or any
missing/duplicate line prints the failing group's `FAIL` line and exits 1.

**Why:** The published HKDF, ChaCha20/Poly1305, NIST AES-GCM, FIPS-197 AES-ECB and RNG
values, together with the typed limit/authentication/AAD negative cases, must be pinned as
exact PASS outcomes by the gate's ffi-only vector check, not only by ad hoc probes.

**Reachability:** `red`

**Base observation:** At base `1183ccc29997213aeccc631367b389e5e61ec031`,
`tests/gate/run.sh` exists and exits 0 with both shared checks and the differential passing,
but it runs no `sc-crypto-vectors` executable and prints none of the required vector lines;
the first missing line is `PASS hkdf-extract-rfc5869-case1`, so the script's own RFC 5869
group assertion fails. This is an assertion failure on the existing gate boundary, not a
compile or fixture error.

**Expected failure where red:** The focused command exits 1 printing
`FAIL s5-vectors-rfc5869`.

**Mock shape:** None; the real local Nix dev shell, Lake/Lean, OpenSSL, and unchanged
differential are the platform under test.

**Paths:** `tests/contracts/ffi-gate-vectors.contract.md`,
`tests/contracts/s5-gate/check.sh`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s5-gate/check.sh vectors
```

### RFC9001 — gate pins RFC 9001 Appendix A initial secrets, labels, header-protection masks, and protected packets at the primitive boundary

**Actor:** A repository maintainer or CI job running the repository gate in the Nix dev shell.

**Boundary:** Process exit status and stdout/stderr of `tests/gate/run.sh` through
`tests/contracts/s5-gate/check.sh rfc9001`.

**Given:** A checkout of the repository at the revision under test with
`tests/contracts/s5-gate/check.sh` present and the dev shell provided by
`nix develop path:$PWD`.

**When:** The maintainer runs
`nix develop path:$PWD -c bash tests/contracts/s5-gate/check.sh rfc9001`.

**Then:** `tests/gate/run.sh` exits 0 and prints no line matching `^FAIL `; the script exits 0
printing `PASS s5-rfc9001-initial-secrets-and-labels`,
`PASS s5-rfc9001-a2-client-initial`, `PASS s5-rfc9001-a3-server-initial`,
`PASS s5-rfc9001-a5-short-header`, and `s5-rfc9001: all cases passed`. The script asserts
that each of the following exact whole lines appears exactly once in the captured gate
output:

- Initial secrets and label derivations (`PASS s5-rfc9001-initial-secrets-and-labels`):
  `PASS rfc9001-initial-secret`, `PASS rfc9001-client-initial-secret`,
  `PASS rfc9001-server-initial-secret`, `PASS rfc9001-hkdf-label-client-in`,
  `PASS rfc9001-hkdf-label-server-in`, `PASS rfc9001-hkdf-label-quic-key`,
  `PASS rfc9001-hkdf-label-quic-iv`, `PASS rfc9001-hkdf-label-quic-hp`,
  `PASS rfc9001-client-key`, `PASS rfc9001-client-iv`, `PASS rfc9001-client-hp`,
  `PASS rfc9001-server-key`, `PASS rfc9001-server-iv`, `PASS rfc9001-server-hp`.
- Appendix A.2 client Initial (`PASS s5-rfc9001-a2-client-initial`):
  `PASS rfc9001-a2-client-initial-nonce`, `PASS rfc9001-a2-client-initial-seal`,
  `PASS rfc9001-a2-client-initial-open`, `PASS rfc9001-a2-client-initial-sample`,
  `PASS rfc9001-a2-client-initial-mask`, `PASS rfc9001-a2-client-initial-header`,
  `PASS rfc9001-a2-client-initial-packet`.
- Appendix A.3 server Initial (`PASS s5-rfc9001-a3-server-initial`):
  `PASS rfc9001-a3-server-initial-nonce`, `PASS rfc9001-a3-server-initial-seal`,
  `PASS rfc9001-a3-server-initial-open`, `PASS rfc9001-a3-server-initial-sample`,
  `PASS rfc9001-a3-server-initial-mask`, `PASS rfc9001-a3-server-initial-header`,
  `PASS rfc9001-a3-server-initial-packet`.
- Appendix A.5 ChaCha20-Poly1305 short header (`PASS s5-rfc9001-a5-short-header`):
  `PASS rfc9001-a5-key`, `PASS rfc9001-a5-iv`, `PASS rfc9001-a5-hp`,
  `PASS rfc9001-a5-ku`, `PASS rfc9001-a5-nonce`, `PASS rfc9001-a5-ciphertext`,
  `PASS rfc9001-a5-open`, `PASS rfc9001-a5-sample`, `PASS rfc9001-a5-mask`,
  `PASS rfc9001-a5-header`, `PASS rfc9001-a5-packet`.

The script also asserts that the line `sc-crypto-vectors: all cases passed` appears exactly
once. Each group's `PASS s5-rfc9001-<group>` line is printed only after every expected line in
that group is present exactly once. Any nonzero gate exit, any `^FAIL ` line, or any
missing/duplicate line prints the failing group's `FAIL` line and exits 1.

**Why:** RFC 9001 Appendix A derives QUIC initial secrets and label keys and protects the
Appendix A.2/A.3/A.5 packets using exactly these primitives; pinning those values through the
gate ensures the published QUIC vectors stay green at the primitive boundary while the QUIC
protocol layer remains in the consumer.

**Reachability:** `red`

**Base observation:** At base `1183ccc29997213aeccc631367b389e5e61ec031`,
`tests/gate/run.sh` exists and exits 0 with both shared checks and the differential passing,
but it runs no `sc-crypto-vectors` executable and prints none of the required RFC 9001 vector
lines; the first missing line is `PASS rfc9001-initial-secret`, so the script's own
initial-secrets group assertion fails. This is an assertion failure on the existing gate
boundary, not a compile or fixture error.

**Expected failure where red:** The focused command exits 1 printing
`FAIL s5-rfc9001-initial-secrets-and-labels`.

**Mock shape:** None; the real local Nix dev shell, Lake/Lean, OpenSSL, and unchanged
differential are the platform under test.

**Paths:** `tests/contracts/ffi-gate-vectors.contract.md`,
`tests/contracts/s5-gate/check.sh`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s5-gate/check.sh rfc9001
```
