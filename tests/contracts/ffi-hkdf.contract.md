# CryptoError and HKDF-SHA256 in sc-crypto-ffi

### PURE1 — ffi-only HKDF surface: ffi consumer succeeds, pure consumer is refused

**Actor:** An external consumer selecting which package provides `ScCrypto`.

**Boundary:** Package-selection build and run boundary across `sc-crypto-ffi` and
`sc-crypto-pure`.

**Given:** Two consumer packages requiring the ffi and pure packages respectively. The ffi
consumer (`s1-extract`) calls `ScCrypto.hkdfExtract`, while the pure consumer source
(`Refuse.lean`) calls `ScCrypto.hkdfExtract`. Both packages also contain a `Control.lean`
calling the existing `ScCrypto.sha256Hex "abc".toUTF8`.

**When:** `bash tests/contracts/s1-pure/check.sh` runs from the repository root in the dev
shell, building and running both controls, building and running the ffi consumer `s1-extract`,
and attempting to build `pure-refuse`.

**Then:** Both controls build and print the FIPS SHA-256 digest. The ffi-selected consumer
builds, exits 0, and prints the RFC 5869 extract PASS lines. The pure-only
`ScCrypto.hkdfExtract` consumer fails to compile with a diagnostic naming `hkdfExtract` as
unknown or unresolved. The check script exits 0 with `PASS pure-control <digest>`,
`PASS ffi-control <digest>`, `PASS ffi-surface`, and
`PASS pure-refuse rejected hkdfExtract`.

**Why:** The new HKDF surface is available only when a consumer chooses `sc-crypto-ffi`; the
pure package gains no declaration.

### ERR1 — CryptoError constructors, equality, rendering, and safe typed refusals

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.CryptoError` and
`ScCrypto.hkdfExpand`.

**Given:** A consumer program constructs all nine `CryptoError` constructors
(`invalidKeyLength`, `invalidNonceLength`, `invalidCiphertextLength`, `invalidBlockLength`,
`invalidOutputLength`, `invalidLabel`, `invalidContext`, `authenticationFailed`,
`entropyUnavailable`), and calls `hkdfExpand` with a PRK containing the canary text
`CANARY-PRK-DO-NOT-LEAK` and an over-limit length.

**When:** The ffi consumer runs `ScCrypto` error checks as executable `s1-err`.

**Then:** Each constructor is equal to itself and distinct from every other constructor under
both `BEq` and `DecidableEq`; `repr` yields a non-empty rendering for every constructor;
`toString` yields a non-empty message for every constructor; the over-limit `hkdfExpand` call
returns `.error .invalidOutputLength`, and the error's `toString` contains neither the canary
PRK text nor secret bytes. The process exits 0 printing `PASS err-cases-distinct`,
`PASS err-repr-present`, `PASS err-tostring-nonempty-nonsecret`, and
`PASS err-hkdf-typed-refusal`.

**Why:** Callers can distinguish and display typed validation failures without leaking key
material, and HKDF validation reaches the typed error branch.

### HKDF1 — RFC 5869 HKDF-Extract vectors including zero-length salt

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.hkdfExtract`.

**Given:** RFC 5869 test cases 1, 2, and 3 (case 3 has a zero-length salt and info), with the
published IKM and salt bytes.

**When:** The ffi consumer computes `ScCrypto.hkdfExtract salt ikm` for each case and prints
the hex results.

**Then:** The process exits 0 and prints `PASS hkdf-extract-rfc5869-case1`,
`PASS hkdf-extract-rfc5869-case2`, and `PASS hkdf-extract-rfc5869-case3`. Each printed PRK
equals the RFC 5869 case value: case 1
`077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5`, case 2
`06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244`, case 3
`19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04` (empty salt treated as
32 zero bytes).

**Why:** RFC 5869 extract behavior, including the zero-length salt rule, is what the QUIC key
schedule builds on.

### HKDF2 — RFC 5869 HKDF-Expand vectors

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.hkdfExpand`.

**Given:** RFC 5869 test cases 1, 2, and 3 PRK, info, and length inputs (L = 42, 82, 42).

**When:** The ffi consumer calls `ScCrypto.hkdfExpand prk info length` for each case.

**Then:** The process exits 0 and prints `PASS hkdf-expand-rfc5869-case1`,
`PASS hkdf-expand-rfc5869-case2`, and `PASS hkdf-expand-rfc5869-case3`. Each call returns
`.ok` bytes of exactly the requested length whose hex equals the RFC 5869 OKM value: case 1
`3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865`,
case 2
`b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87`,
case 3
`8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8`.

**Why:** HKDF-Expand output bytes and requested-length truncation must match RFC 5869.

### HKDF3 — RFC 8446 HKDF-Expand-Label encoding and values

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.hkdfExpandLabel`.

**Given:** The RFC 9001 Appendix A.1 initial-secret values and an independently computed
non-empty-context vector (secret = RFC 5869 case 1 PRK, label `"ctx test"`, context
`01020304`, length 32).

**When:** The ffi consumer calls `ScCrypto.hkdfExpandLabel secret label context length` for
each label case.

**Then:** The process exits 0 and prints PASS lines for labels `client in` (32 bytes,
`c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea`), `server in` (32 bytes,
`3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b`), client `quic key`
(16 bytes, `1f369613dd76d5467730efcbe3b1a22d`), client `quic iv` (12 bytes,
`fa044b2f42a3fd3b46fb255c`), client `quic hp` (16 bytes,
`9f50449e04a0e810283a1e9933adedd2`), server `quic key` (16 bytes,
`cf3a5331653c364c88f0f379b6067e37`), server `quic iv` (12 bytes,
`0ac1493ca1905853b0bba03e`), server `quic hp` (16 bytes,
`c206b8d9b9f0f37644430b490eeaa314`), and the non-empty-context vector with the exact
independently computed 32-byte hex
`e4fccfb4f05f6332fd33bb0bfe8deaec1efa1f0d5382b1582811c7e491122a68`. Every call returns
`.ok`.

**Why:** Consumers need the TLS 1.3 HkdfLabel encoding (`tls13 ` prefix, length, label,
context) without duplicating it.

### HKDF4 — HKDF output-length boundaries 0, 8160, 8161

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.hkdfExpand` and
`ScCrypto.hkdfExpandLabel`.

**Given:** RFC 5869 case 1 PRK and info, and an independently computed SHA-256 digest of the
8160-byte HKDF-Expand output.

**When:** The ffi consumer calls `hkdfExpand` with lengths 0, 8160, and 8161, and
`hkdfExpandLabel` with lengths 8160 and 8161.

**Then:** The process exits 0 and prints `PASS hkdf-expand-zero` (returns `.ok` empty bytes),
`PASS hkdf-expand-max-8160` (returns `.ok` 8160 bytes whose SHA-256 hex equals
`06ce7419405a88a66ba5c9795579cb05130c85101924d187552a0f7f57deb091`),
`PASS hkdf-expand-reject-8161` (`.error .invalidOutputLength`),
`PASS hkdf-expand-label-max-8160` (`.ok` 8160 bytes), and
`PASS hkdf-expand-label-reject-8161` (`.error .invalidOutputLength`).

**Why:** RFC 5869 allows at most 255 blocks (8160 bytes for SHA-256); the limit must not
off-by-one or silently truncate.

### HKDF5 — Expand-Label label/context UTF-8 byte boundaries

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.hkdfExpandLabel`.

**Given:** A fixed 32-byte secret and labels and contexts at the RFC 8446 §7.1 boundaries,
including multibyte UTF-8 labels.

**When:** The ffi consumer calls `hkdfExpandLabel secret label context 16` with a 249-byte
ASCII label, a 250-byte ASCII label, a 250-byte UTF-8 multibyte label (125 copies of `é`), a
249-byte UTF-8 multibyte label (124 copies of `é` plus `a`), a 255-byte context, and a
256-byte context.

**Then:** The process exits 0 and prints `PASS hkdf-label-249`, `PASS hkdf-label-250-rejected`
(`.error .invalidLabel`), `PASS hkdf-label-utf8-250-rejected` (`.error .invalidLabel`),
`PASS hkdf-label-utf8-249`, `PASS hkdf-context-255`, and
`PASS hkdf-context-256-rejected` (`.error .invalidContext`). Accepted calls return `.ok` 16
bytes; rejected calls return the named typed error with no success value.

**Why:** Label limits are UTF-8 byte lengths (six-byte `tls13 ` prefix plus 249-byte label
fits the uint8 length field) and context length is capped at 255 bytes.
