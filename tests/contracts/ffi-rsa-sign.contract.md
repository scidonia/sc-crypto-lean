# RSA-SHA256 PKCS#1 v1.5 signing in sc-crypto-ffi

## Fixture provenance

All fixture keys are inert test-only PEMs; none is a credential. The linked OpenSSL library
from the dev shell (`-lcrypto`) is the platform under test; no OpenSSL fake is used. The
expected signatures below were derived independently with the dev-shell `openssl` CLI in a
fresh temporary directory, never copied from implementation output or from the repository's
`sc-crypto-vectors` check.

OpenSSL version: `OpenSSL 3.5.8 25 Aug 2026 (Library: OpenSSL 3.5.8 25 Aug 2026)`.

- **RSA-2048 test key** embedded in `s6-ffi/Vectors.lean` and `s6-ffi/Surface.lean`:
  generated with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`
  (PKCS#8 `BEGIN PRIVATE KEY`), SHA-256
  `142d32991e45b941f9981d855470b1adf86a5a2d9f726f45b1905795b30e04d1`. `openssl asn1parse`
  shows the key algorithm `rsaEncryption`.
- **Messages** signed with that key:
  - ASCII JWT-like input (53 bytes):
    `eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2lnbmF0dXJl`
    (hex `65794a68624763694f694a53557a49314e694a392e65794a7063334d694f694a305a584e30496e302e63326c6e626d463064584a6c`).
  - Empty byte array (0 bytes).
  - Binary input (14 bytes):
    `00010200ff7f80fe10deadbeef00`.
- **Expected signatures**: for each message, `openssl dgst -sha256 -sign rsa2048.pem -out
  sig.bin msg.bin`, verified with `openssl dgst -sha256 -verify rsa2048.pub.pem -signature
  sig.bin msg.bin` (`Verified OK`). Raw signature bytes are pinned in RSA2 below, with
  SHA-256 fingerprints of the raw signature files:
  - JWT-like message: `c50a8f9c801f2845f689edfc895fe78d47b3423a4c62456592aa54c337ed97a7`
  - Empty message: `9c956ffa63779bddbc48e8561788057138805a62937bc2cab84583c1fe692e76`
  - Binary message: `bf823dba5c71fd7b935d5ed02c3010980e20071d8f8a1280e5751e0cdc913d61`
- **EC prime256v1 key** embedded in `s6-ffi/WrongShape.lean`: generated with
  `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`, SHA-256
  `2fe9dd85674702ce252e07b6d68eb9aa5f72cbe0e4aa9bd753f86a6f0161cb6b`. `openssl asn1parse`
  shows `id-ecPublicKey` and `prime256v1`.
- **RSA-PSS-restricted key** embedded in `s6-ffi/WrongShape.lean`: generated with
  `openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048`, SHA-256
  `63059e9acaf88d1ff0e42e71af58a650a88a2ceca506cc68321fadff2e618aac`. `openssl asn1parse`
  shows key algorithm `rsassaPss`.
- **Small RSA key** embedded in `s6-ffi/SignFailure.lean`: a 384-bit RSA private key
  (PKCS#1 `BEGIN RSA PRIVATE KEY`, e = 65537) built from two 192-bit primes generated with
  `openssl prime -generate -bits 192`, SHA-256
  `79d02ffc5fa269ff36d5c2d34c8c26349c3b9b238a44e20f8d3d1f3c0dc06e85`. `openssl pkey -in
  small.pem -text -noout` reports `Private-Key: (384 bit, 2 primes)`, while `openssl dgst
  -sha256 -sign small.pem` fails with `digest too big for rsa key`.
- **Encrypted PKCS#8 key** embedded in `s6-ffi/MalformedPem.lean`: generated as an RSA-2048
  key and encrypted with `openssl pkcs8 -topk8 -v2 aes-256-cbc -passout
  pass:sc-crypto-lean-test-passphrase`, SHA-256
  `14fa86469da710316c8e90b795d4760be2b99d24d25d427adf59eda277f73e82`. `openssl asn1parse`
  shows PBES2/PBKDF2; decrypting with the passphrase
  `sc-crypto-lean-test-passphrase` yields `Private-Key: (2048 bit, 2 primes)` and signs the
  JWT-like message (verified `Verified OK`); a wrong passphrase fails. The key therefore
  would sign if a prompt accepted a passphrase.

## Common fixture and mock shape

No network, model, clock, or external service is used. All runtime scenarios read embedded
PEM text and message bytes only; the signing path under test creates no temporary file and
reads none. The linked OpenSSL library from the dev shell (`-lcrypto`) is the platform under
test for positive and refusal cases.

## RSA1 — FFI-only public signing surface and pure omission (C1)

**Actor:** An external consumer selecting which package provides `ScCrypto`.

**Boundary:** Package-selection build and run boundary across `sc-crypto-ffi` and
`sc-crypto-pure`: compiled ffi consumer process output over public
`ScCrypto.rsaSignPkcs1v15Sha256` and public `ScCrypto.CryptoError`, and the pure consumer's
build diagnostic.

**Given:** `tests/contracts/s6-ffi` requires `../../../packages/sc-crypto-ffi` and contains
`Control.lean` and `Surface.lean`; `tests/contracts/s6-pure` requires
`../../../packages/sc-crypto-pure` and contains `Control.lean` and `Refuse.lean`.
`Surface.lean` type-ascribes `ScCrypto.rsaSignPkcs1v15Sha256 : String → ByteArray → Except
ScCrypto.CryptoError ByteArray`, references the three new constructors
`invalidPrivateKeyPem`, `unsupportedPrivateKey`, `signingFailed`, signs a fixed valid RSA
test key and message, and prints `PASS rsa-surface` only when the result is `.ok` with a
non-empty signature. `Refuse.lean` calls `ScCrypto.rsaSignPkcs1v15Sha256` from the pure
package.

**When:** `nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh surface` builds
and runs the ffi control and `s6-surface`, then attempts to build the pure refusal consumer
`s6-pure-refuse`.

**Then:** The ffi control builds and prints
`PASS s6-ffi-control ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`;
`s6-surface` builds, exits 0, and prints exactly `PASS rsa-surface`; the pure control prints
`PASS s6-pure-control ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`;
building `s6-pure-refuse` fails (nonzero) with a compiler diagnostic binding
`rsaSignPkcs1v15Sha256` to unknown identifier/unknown constant/unresolved; the check script
exits 0 printing `PASS rsa-surface`,
`PASS pure-refuse rejected rsaSignPkcs1v15Sha256`, and `s6-surface: all cases passed`.

**Why:** The signing operation is available only in `sc-crypto-ffi`, with the declared
public signature and error type, and the pure package gains no declaration.

**Reachability:** `new surface`.

**Base observation:** At base `8541e02454cc9202f4bc681607d2ef726efc6662`, absence evidence:
`s6-surface` fails to compile with unknown identifier `ScCrypto.rsaSignPkcs1v15Sha256` and
unknown constructor names `invalidPrivateKeyPem`/`unsupportedPrivateKey`/`signingFailed`;
no pre-change assertion run exists for the missing public boundary. Detector-validity
control: `s6-ffi-control` and `s6-pure-control` build and print the exact byte-pinned
SHA-256 digest on the same Lake/Lean detector in the same base copy. Equivalent exposure:
a search over both packages at the base revision for public signing/PEM/private-key
declarations finds no signing boundary under any name. No cut is staged.

**Mock shape:** None; real Lean/Lake build against the real local packages, with only the
fixed SHA-256 control and fixture source.

**Paths:** `tests/contracts/ffi-rsa-sign.contract.md`,
`tests/contracts/s6-ffi/lakefile.lean`, `tests/contracts/s6-ffi/check.sh`,
`tests/contracts/s6-ffi/Control.lean`, `tests/contracts/s6-ffi/Surface.lean`,
`tests/contracts/s6-pure/lakefile.lean`, `tests/contracts/s6-pure/Control.lean`,
`tests/contracts/s6-pure/Refuse.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh surface
```

## RSA2 — RSA-SHA256 PKCS#1 v1.5 signature bytes match independent OpenSSL cross-check (C2, C7)

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public
`ScCrypto.rsaSignPkcs1v15Sha256` (and `ScCrypto.hexLower` as an observable rendering).

**Given:** A fixed test-only RSA-2048 private key PEM embedded in
`tests/contracts/s6-ffi/Vectors.lean` and three fixed messages: the ASCII JWT-like signing
input `eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2lnbmF0dXJl`, the empty byte array, and
the binary message `00010200ff7f80fe10deadbeef00`. The expected signatures are derived
independently with OpenSSL as recorded under Fixture provenance.

**When:** `nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh vectors` builds
and runs `s6-vectors`, which for each vector calls
`ScCrypto.rsaSignPkcs1v15Sha256 keyPem message` and compares the returned bytes against the
parsed expected bytes.

**Then:** For each vector, the result is `.ok signature` with `signature.size ==
expected.size` and byte-for-byte `signature == expected` where `expected` is
`bytesOfHex expectedHex`, and `ScCrypto.hexLower signature == expectedHex`; each call
produces exactly the pinned raw RSASSA-PKCS1-v1_5 SHA-256 signature (empty message signs
the SHA-256 digest of the empty string; binary bytes are signed as raw bytes, not
text-decoded). The expected signature hexes are:

- JWT-like ASCII message:
  `45909580e7633ec49efc22ad828bedb49494a08847aa02bcfe2c0bc7f3d8afdce04f6026205149bc56a92f33b2817b257780b5105fedfd76bc77b78e405abe7060dd4cf4f9f3512204de05ae59e0db61fbcc3986d95e221caaaa00cd7b861e5bcfac4cdddf087f23d8099e773d89455759316f022bb138e00832599d9c34eaf8db1b3c4431d7bc4f5f6d191eb3e9d6dd124090ce97849ae3aa68929fc263273f3f13e001f768ed6105ea1511190f05dade69822140266eb88c8a81278747227b530e4787758c943f32293e2ed6893c6da208b8b975ede50e9618d106884230912b0ff150a9f1f2d4f353f766517e72fb9343ba8e9bc279aa3f2d8ca85dfac967`
- Empty message:
  `3696f1b639f2f92ee05d014f9a726036dc5e326d3a3a73eebaa60170201a76c6d7f6730d560faecfda833adf970cfad5081c7cc28c5f7a30909d07794e93843a97f3fbdf3d9428fc02ce25ca89c33bbd1f0236d76b9a08dbb1a72e7bba143296027f4b8b3d77604227bcd57b93c33d96b4439879a50b6f3e02138d10885d3882d4669d36b55d89d896043535f9ddc2dc56596504d90855f972016c5aa0ed25b1085e1d5bccee295709cbb9990a3d8fdef5b687f16edad0453730b1d3979bc04f42504887f2b91d55cf7e1a015a351c020e2387661124e724242e27e12b6961e02ab051d8670fb73510377c156d6239f3a8776d0da85983cae1045466d5ff9764`
- Binary message:
  `3a809b18d1b75ecf2107f3afb4c01bac14e53f3d0a8af44a8b9b0735bba7b7bca4c0cff71bdb5fbaad009f124f95b23bbdaadfdba38698c1d28ab00c69175155bbf14327ef8d09d2287bf42dfe5395fae4b36817b933a187cd06ee5f1589e08686fe04286f53c6e687b28c466eb2d20ea0687838005517f238a0b0be3039d41a99f4d40b262768def5647f8b511a4cd9d63cde51ebfacd2a350fd158303f234e30c62ed5f702085c6d77a72a01130a976f6ec5e149b7ab2018963669d92ca1054ba9720ceab888ac213e05e1d4c35587e17f1b96175383d035725aea18f9dbf0a6d56bf862915b37acdcc5cb2ab837a53df8bca839264909aec10d6591683f51`

The process exits 0 printing exactly `PASS rsa-vector-jwt-ascii`,
`PASS rsa-vector-empty-message`, `PASS rsa-vector-binary-message`, and
`s6-vectors: all cases passed`; any mismatch prints `FAIL <case>` and exits 1.

**Why:** The public operation must return the exact deterministic RSASSA-PKCS1-v1_5
SHA-256 signature bytes over arbitrary input, independently cross-checked against OpenSSL
rather than merely asserting a self-derived shape.

**Reachability:** `new surface`.

**Base observation:** At base `8541e02454cc9202f4bc681607d2ef726efc6662`, absence evidence:
the `s6-vectors` consumer fails to compile with unknown identifier
`ScCrypto.rsaSignPkcs1v15Sha256`; the intended public signing boundary does not exist
there under any name. Detector-validity control: `s6-ffi-control` builds and prints the
exact byte-pinned SHA-256 digest in the same base copy on the same Lake/Lean detector.
Equivalent exposure: the base search finds no signing operation in either package. No cut
is staged.

**Mock shape:** None; real linked OpenSSL and fixed test key/messages. The OpenSSL CLI
cross-check is offline provenance derivation and verification in a temporary directory,
not part of the runtime scenario path; the runtime fixture only reads embedded constants.

**Paths:** `tests/contracts/ffi-rsa-sign.contract.md`,
`tests/contracts/s6-ffi/lakefile.lean`, `tests/contracts/s6-ffi/check.sh`,
`tests/contracts/s6-ffi/Control.lean`, `tests/contracts/s6-ffi/Vectors.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh vectors
```

## RSA3 — malformed and encrypted PEM refused as `invalidPrivateKeyPem` without panic or prompt (C3, C6 partial)

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public
`ScCrypto.rsaSignPkcs1v15Sha256` and `ScCrypto.CryptoError`.

**Given:** `tests/contracts/s6-ffi/MalformedPem.lean` embeds five invalid PEM inputs:
empty string, non-PEM garbage, a truncated PEM header/body, a PEM with invalid base64/body,
and the encrypted PKCS#8 private key PEM (`-----BEGIN ENCRYPTED PRIVATE KEY-----`)
encrypted under the test-only passphrase `sc-crypto-lean-test-passphrase`. The encrypted
PEM decrypts with that passphrase to a valid RSA key, verified offline with OpenSSL as
recorded under Fixture provenance, so a prompt-and-accept bug would proceed to signing.
The check script invokes the executable with the matching passphrase line supplied on
stdin and with stdin from `/dev/null`; no passphrase is supplied through any Lean API.

**When:** `nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh malformed` builds
and runs `s6-malformed` for both the passphrase-on-stdin and empty-stdin invocations.

**Then:** Every call returns exactly `.error .invalidPrivateKeyPem` (constructor equality,
not success or another error), the process exits 0 without crashing/panicking, and prints
exactly `PASS rsa-malformed-empty`, `PASS rsa-malformed-garbage`,
`PASS rsa-malformed-truncated`, `PASS rsa-malformed-invalid-body`,
`PASS rsa-malformed-encrypted-no-prompt-sentinel`, and
`s6-malformed: all cases passed`. In particular, the encrypted key with its matching
passphrase available on stdin is still refused as `.invalidPrivateKeyPem` and never returns
`.ok`; the check script prints `PASS malformed` only if all expected lines appear exactly
once and no `FAIL` line appears.

**Why:** Caller-supplied malformed or encrypted PEM must be a typed refusal, not a process
abort and not an interactive or stdin-consuming password prompt.

**Reachability:** `new surface`.

**Base observation:** At base `8541e02454cc9202f4bc681607d2ef726efc6662`, absence evidence:
`s6-malformed` fails to compile with unknown identifier `ScCrypto.rsaSignPkcs1v15Sha256`
and unknown `CryptoError` constructors; no signing boundary exists under any name.
Detector-validity control: the byte-pinned SHA-256 control builds and prints the exact
digest in the same base copy on the same detector. Equivalent exposure: the base search
finds no signing operation. No cut is staged.

**Mock shape:** None; real OpenSSL parsing and fixed inert test PEMs. The encrypted test PEM
and known passphrase are committed fixture constants, with decryptability verified offline
by OpenSSL CLI in a temporary directory; no passphrase is accepted by the Lean API.

**Paths:** `tests/contracts/ffi-rsa-sign.contract.md`,
`tests/contracts/s6-ffi/lakefile.lean`, `tests/contracts/s6-ffi/check.sh`,
`tests/contracts/s6-ffi/Control.lean`, `tests/contracts/s6-ffi/MalformedPem.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh malformed
```

## RSA4 — EC and RSA-PSS private keys refused as `unsupportedPrivateKey` (C4)

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public
`ScCrypto.rsaSignPkcs1v15Sha256` and `ScCrypto.CryptoError`.

**Given:** `tests/contracts/s6-ffi/WrongShape.lean` embeds fixed valid PEM private keys of
non-RSA-signing shapes: an EC prime256v1 private key and an RSA-PSS-restricted
(`id-RSASSA-PSS`) private key. Each key parses under OpenSSL CLI as its stated key type as
recorded under Fixture provenance, and the scenario uses a fixed valid RSA message input.

**When:** `nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh wrong-shape`
builds and runs `s6-wrong-shape`.

**Then:** Each call returns exactly `.error .unsupportedPrivateKey` (never `.ok` and never
a different constructor), the process exits 0 with no panic, and prints exactly
`PASS rsa-wrong-shape-ec`, `PASS rsa-wrong-shape-rsa-pss`, and
`s6-wrong-shape: all cases passed`; any other result prints `FAIL <case>` and exits 1.

**Why:** A key that parses but is not an unrestricted RSA signing key must be refused with
its own typed error rather than signed with or reported as malformed PEM.

**Reachability:** `new surface`.

**Base observation:** At base `8541e02454cc9202f4bc681607d2ef726efc6662`, absence evidence:
`s6-wrong-shape` fails to compile with unknown identifier `ScCrypto.rsaSignPkcs1v15Sha256`
and unknown `CryptoError.unsupportedPrivateKey`. Detector-validity control: the byte-pinned
SHA-256 control builds and runs green in the same base copy on the same detector.
Equivalent exposure: the base search finds no key-shape signing boundary in either
package. No cut is staged.

**Mock shape:** None; real OpenSSL parsing of fixed inert EC/RSA-PSS test PEMs; provenance
verified offline with OpenSSL CLI in a temporary directory.

**Paths:** `tests/contracts/ffi-rsa-sign.contract.md`,
`tests/contracts/s6-ffi/lakefile.lean`, `tests/contracts/s6-ffi/check.sh`,
`tests/contracts/s6-ffi/Control.lean`, `tests/contracts/s6-ffi/WrongShape.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh wrong-shape
```

## RSA5 — OpenSSL signing failure on a valid RSA key refuses as `signingFailed` (C5)

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public
`ScCrypto.rsaSignPkcs1v15Sha256` and `ScCrypto.CryptoError`.

**Given:** `tests/contracts/s6-ffi/SignFailure.lean` embeds a fixed valid 384-bit RSA
private key too small to hold a SHA-256 PKCS#1 v1.5 DigestInfo, verified with OpenSSL CLI
provenance in a temporary directory to parse as an RSA key while `openssl dgst -sha256
-sign` fails with `digest too big for rsa key`. The call uses a fixed message.

**When:** `nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh sign-failure`
builds and runs `s6-sign-failure`.

**Then:** The call returns exactly `.error .signingFailed` (never `.ok`, never a
partial/empty signature, never `.invalidPrivateKeyPem` or `.unsupportedPrivateKey`), the
process exits 0 without panic, and prints exactly `PASS rsa-sign-failure` and
`s6-sign-failure: all cases passed`; any other result prints `FAIL rsa-sign-failure` and
exits 1.

**Why:** A parsed RSA key for which OpenSSL cannot complete signing must surface the
distinct typed signing-failure error rather than panicking or misclassifying the key.

**Reachability:** `new surface`.

**Base observation:** At base `8541e02454cc9202f4bc681607d2ef726efc6662`, absence evidence:
`s6-sign-failure` fails to compile with unknown identifier `ScCrypto.rsaSignPkcs1v15Sha256`
and unknown `CryptoError.signingFailed`. Detector-validity control: the byte-pinned SHA-256
control builds and runs green in the same base copy on the same detector. Equivalent
exposure: the base search finds no signing boundary. No cut is staged.

**Mock shape:** None; real OpenSSL signing failure through a fixed small valid RSA test key,
with no linker wrap or fake required.

**Paths:** `tests/contracts/ffi-rsa-sign.contract.md`,
`tests/contracts/s6-ffi/lakefile.lean`, `tests/contracts/s6-ffi/check.sh`,
`tests/contracts/s6-ffi/Control.lean`, `tests/contracts/s6-ffi/SignFailure.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh sign-failure
```

## RSA6 — repository gate pins RSA signing vectors and typed refusal lines (C7)

**Actor:** A repository maintainer or CI job running the repository gate in the Nix dev
shell.

**Boundary:** Process exit status and stdout/stderr of `tests/gate/run.sh` through
`tests/contracts/s6-ffi/check.sh gate`.

**Given:** A checkout at the revision under test with
`packages/sc-crypto-ffi/check/Vectors.lean` carrying the RSA cases and
`tests/contracts/s6-ffi/check.sh` present.

**When:** `nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh gate` runs
`bash tests/gate/run.sh`, captures combined output, and asserts the required RSA lines.

**Then:** `tests/gate/run.sh` exits 0 and its output has no line matching `^FAIL `; the
check script exits 0 printing `PASS rsa-vectors` and `s6-gate: all cases passed` only when
each of the following exact whole lines appears exactly once in the captured gate output:
`PASS rsa-sign-pkcs1v15-sha256-jwt-message`,
`PASS rsa-sign-pkcs1v15-sha256-empty-message`, `PASS rsa-sign-error-to-string`,
`PASS rsa-sign-malformed-empty`, `PASS rsa-sign-malformed-garbage`,
`PASS rsa-sign-malformed-truncated`, `PASS rsa-sign-malformed-encrypted-no-passphrase`,
`PASS rsa-sign-malformed-invalid-body`, `PASS rsa-sign-ec-key-refused`,
`PASS rsa-sign-rsa-pss-key-refused`, `PASS rsa-sign-signing-failure`, plus exactly one
`sc-crypto-vectors: all cases passed`. Any nonzero gate exit, any `^FAIL ` line, or any
missing/duplicate required line prints `FAIL rsa-vectors` and exits 1.

**Why:** The repository gate must continue to build both packages and the differential
while pinning the new RSA-SHA256 positive and negative check cases as live coverage.

**Reachability:** `red`.

**Base observation:** At base `8541e02454cc9202f4bc681607d2ef726efc6662`,
`tests/gate/run.sh` exists and exits 0 printing the shared checks, the existing
`sc-crypto-vectors` cases, and the differential, but prints none of the required RSA lines;
the first missing line is `PASS rsa-sign-pkcs1v15-sha256-jwt-message`, so `check.sh gate`'s
own group assertion fails at the missing-line assertion (not a compile/setup failure). No
cut is staged.

**Expected failure where red:** The focused command exits 1 printing `FAIL rsa-vectors`,
with `gate_status=0` and the existing gate output observed.

**Mock shape:** None; real local Nix dev shell, Lake/Lean, OpenSSL, and unchanged
differential script are the platform under test.

**Paths:** `tests/contracts/ffi-rsa-sign.contract.md`, `tests/contracts/s6-ffi/check.sh`.

**Focused command:**

```bash
nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh gate
```

## No-new-scenario outcomes (focused alternatives)

### C6 — no temporary file, subprocess, or CLI route

**Judgment and reason:** No separate external scenario fits the no-side-effect proposition
beyond RSA3's observable encrypted-PEM refusal: the public boundary returns a byte
array/typed error and does not expose filesystem/process telemetry, and the repository has
no tracing harness; a new pre-fix scenario for a non-existent API cannot establish a
pre-change observation. This is a structural/implementation property checked by focused
source inspection and the in-process gate runs, so it is a `focused alternative`.

**Base observation:** No meaningful pre-fix behavior or boundary exists for "signing does
not spawn a process or write a key file" because base `8541e02454cc9202f4bc681607d2ef726efc6662`
has no signing boundary under any name; the existing code has no signing call path to
observe. The focused check selected instead is source inspection of the added
bridge/wrapper/build wiring together with the gate run and RSA3's encrypted-PEM/no-prompt
case.

**Focused evidence:** Inspect `packages/sc-crypto-ffi/c/rsa.c` (non-prompting password
callback; `BIO_new_mem_buf` + `PEM_read_bio_PrivateKey` in memory, no file/process calls;
`EVP_DigestSignInit`/`Update`/`Final` on in-memory buffers),
`packages/sc-crypto-ffi/ScCrypto.lean` (UTF-8 bytes to the raw bridge), and
`packages/sc-crypto-ffi/lakefile.lean` (only adds `c/rsa.c` to the static archive). Confirm
no `fopen`, `tmpfile`, `mkstemp`, `system`, `popen`, `fork`, `exec*`, or `openssl` CLI
invocation exists in the signing path; the only external symbols are linked OpenSSL library
calls through `-lcrypto`. Run the gate command to show the in-process check path; RSA3
supplies the encrypted-PEM refusal with the matching passphrase on stdin.

**Mock shape:** None for source inspection; RSA3 uses fixed inert PEM fixtures and real
OpenSSL without subprocess.

**Paths:** `packages/sc-crypto-ffi/c/rsa.c` (inspection only),
`packages/sc-crypto-ffi/ScCrypto.lean` (inspection only),
`packages/sc-crypto-ffi/lakefile.lean` (inspection only),
`tests/contracts/ffi-rsa-sign.contract.md`,
`tests/contracts/s6-ffi/MalformedPem.lean`, `tests/contracts/s6-ffi/check.sh`.

**Focused command / inspection:** `nix develop path:$PWD -c tests/gate/run.sh` plus the
anchored source inspection above; RSA3 command
`nix develop path:$PWD -c bash tests/contracts/s6-ffi/check.sh malformed`.

**Reachability:** `focused alternative`.

### C8 — existing public surface and pure package preserved

**Judgment and reason:** No new scenario is needed for preserving existing behavior; the
existing pinned contract union and repository gate already define and observe those
outcomes at base. This is a `focused alternative` with the existing contract suite as the
focused check.

**Base observation:** At base `8541e02454cc9202f4bc681607d2ef726efc6662`, the existing
pinned contracts and gate are green (base gate exits 0 with shared checks, existing vectors,
and differential); there is no pre-fix failure for "existing behavior stays unchanged", so
the focused alternative is the existing contract/check union rather than a new red. The
change must leave that union green.

**Focused evidence:** Re-run the existing pinned contracts together
(`tests/contracts/ffi-hkdf.contract.md` scenarios PURE1/ERR1/HKDF*,
`ffi-aead.contract.md` AEAD*, `ffi-header-protection.contract.md` AESECB*/CHACHA*,
`ffi-random.contract.md` RNG*, `ffi-gate-vectors.contract.md` GATE1/VEC1/RFC9001,
`readme-docs.contract.md` README1, and the existing fixture check scripts
`tests/contracts/s1-pure/check.sh`, `tests/contracts/s1-ffi/*`, `s2-ffi`, `s3-ffi/check.sh`,
`s4-ffi`, `s5-gate/check.sh` as currently invoked by their contracts) and
`nix develop path:$PWD -c tests/gate/run.sh`; inspect `git diff -- packages/sc-crypto-pure`
empty and existing `CryptoError` constructors / public signatures unchanged in
`packages/sc-crypto-ffi/ScCrypto.lean`.

**Mock shape:** None; existing tests and real local OpenSSL/Lake platform.

**Paths:** Existing contract files and fixtures unchanged; this contract records the
preservation evidence in `tests/contracts/ffi-rsa-sign.contract.md`.

**Focused command:** `nix develop path:$PWD -c tests/gate/run.sh` plus the existing pinned
contract commands.

**Reachability:** `focused alternative`.
