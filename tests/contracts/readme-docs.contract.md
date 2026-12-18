# README ffi-only surface and side-channel documentation

### README1 — README declares the ffi-only surface, pure omission and side-channel posture, and production use of sc-crypto-ffi

**Actor:** A repository maintainer or reader verifying the README's documented package surface
and side-channel/production-use guidance.

**Boundary:** The contents of `README.md` as read through
`tests/contracts/c10-readme/check.sh`.

**Given:** A checkout of the repository at the revision under test with `README.md` present and
`tests/contracts/c10-readme/check.sh` present.

**When:** The reader runs
`nix develop path:$PWD -c bash tests/contracts/c10-readme/check.sh`.

**Then:** The script exits 0 and prints exactly the five `PASS` lines below and
`readme-docs: all cases passed`. It normalizes runs of whitespace and line wraps to single
spaces within each blank-line-delimited Markdown block, matches exact literals within a single
normalized block, and checks the stale-claim absence assertions on the whitespace-normalized
whole README with the same literal detector it validates first. Groups are evaluated in order
and all groups are evaluated even when some fail:

1. `PASS readme-detector-controls`: the script's literal detector, applied to a built-in
   control string containing the three stale phrases `with the same declarations`,
   `two interchangeable packages`, and `only SHA-256 differs`, finds all three. The group
   prints `PASS readme-detector-controls` only if all three match.
2. `PASS readme-ffi-only-surface`: some single blank-line-delimited README block contains,
   after collapsing runs of whitespace and newlines to single spaces, this exact two-sentence
   literal sequence with identifiers, backticks, and punctuation intact:

   ```text
   `sc-crypto-ffi` is the only package that exposes the packet-protection primitives: HKDF-SHA256 (`hkdfExtract`, `hkdfExpand`, `hkdfExpandLabel`), AEAD (`AeadAlgorithm`, `aeadSeal`, `aeadOpen`), header-protection blocks (`aesEcbEncryptBlock`, `chacha20Block`), OS random bytes (`randomBytes`), and `CryptoError`. `sc-crypto-pure` omits those primitives and implements only the shared SHA-256, HMAC-SHA256, lowercase hex, and base64 declarations.
   ```

   The script matches the exact normalized literal, not individual tokens.
3. `PASS readme-pure-side-channel-posture`: some single blank-line-delimited README block
   contains, after collapsing runs of whitespace and newlines to single spaces, this exact
   literal sentence:

   ```text
   `sc-crypto-pure` is not constant-time and is not formally verified.
   ```
4. `PASS readme-production-uses-ffi`: some single blank-line-delimited README block contains,
   after collapsing runs of whitespace and newlines to single spaces, this exact literal
   sentence:

   ```text
   Production packet protection uses the OpenSSL-backed `sc-crypto-ffi` package.
   ```
5. `PASS readme-stale-surface-claims-absent`: the whitespace-normalized whole README contains
   none of the exact stale literals `with the same declarations`,
   `two interchangeable packages`, or `only SHA-256 differs`, each found by the same detector
   validated on the control string in group 1.

A failed group prints its `FAIL <group>` line; the script then prints
`readme-docs: <n> failure(s)` and exits 1. A missing or unreadable `README.md` is a setup
failure with a nonzero exit and a clear diagnostic, not a scenario red.

**Why:** The README is the user-facing documentation surface for this request: it must state
the ffi-only packet-protection surface, the pure package's omission and side-channel posture,
and production use of the OpenSSL-backed package, and it must not retain the stale claim that
the packages expose the same declarations and are interchangeable.

**Reachability:** `red`

**Base observation:** At the current pre-README-update worktree, whose `README.md` is
byte-identical to base `1183ccc29997213aeccc631367b389e5e61ec031`, the README document boundary
exists and the script reaches its assertions. It exits 1 printing
`PASS readme-detector-controls`, then `FAIL readme-ffi-only-surface`,
`FAIL readme-pure-side-channel-posture`, `FAIL readme-production-uses-ffi`,
`FAIL readme-stale-surface-claims-absent`, and `readme-docs: 4 failure(s)`. This is an
assertion red on the existing document boundary, not `new surface` and not a setup failure;
no cut is staged.

**Expected failure where red:** The focused command exits 1 with the four `FAIL` lines above
and `readme-docs: 4 failure(s)`; the runner records the exact command, exit status, output,
and README revision/hash.

**Mock shape:** None; the real `README.md` is read directly by the fixture, with no external
system, network, clock, model, or filesystem outside the repository.

**Paths:** `tests/contracts/readme-docs.contract.md`,
`tests/contracts/c10-readme/check.sh`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/c10-readme/check.sh
```
