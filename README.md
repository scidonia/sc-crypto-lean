# sc-crypto-lean

SHA-256, HMAC-SHA256, lowercase hex, and base64 for Lean 4, plus OpenSSL-backed QUIC
packet-protection primitives and RSA-SHA256 PKCS#1 v1.5 signing in `sc-crypto-ffi`.

| Package | SHA-256 | HMAC-SHA256, hex, base64 | FFI-only primitives | Native dependency |
| --- | --- | --- | --- | --- |
| `sc-crypto-pure` | Pure Lean | Pure Lean | Omitted | None |
| `sc-crypto-ffi` | OpenSSL `EVP_Digest` | Lean over OpenSSL SHA-256 | HKDF-SHA256, AEAD, header-protection blocks, OS random bytes, RSA-SHA256 PKCS#1 v1.5 signing | `libcrypto` |

`sc-crypto-ffi` is the only package that exposes the packet-protection primitives:
HKDF-SHA256 (`hkdfExtract`, `hkdfExpand`, `hkdfExpandLabel`), AEAD (`AeadAlgorithm`,
`aeadSeal`, `aeadOpen`), header-protection blocks (`aesEcbEncryptBlock`, `chacha20Block`),
OS random bytes (`randomBytes`), and `CryptoError`. `sc-crypto-pure` omits those primitives
and implements only the shared SHA-256, HMAC-SHA256, lowercase hex, and base64 declarations.

`sc-crypto-ffi` also exposes RSA-SHA256 PKCS#1 v1.5 signing (`rsaSignPkcs1v15Sha256`). It
signs arbitrary message bytes, including empty input, with a PEM private key supplied as
text, returning the raw signature bytes. Malformed or encrypted PEM, a parsed key that is
not an unrestricted RSA key (including RSA-PSS and EC keys), and OpenSSL signing failures
return the typed `CryptoError` values `invalidPrivateKeyPem`, `unsupportedPrivateKey`, and
`signingFailed`. Signing accepts no passphrase, writes no temporary file, and spawns no
subprocess. RSA-PSS, other digests, and public-key or X.509 certificate parsing are not
provided.

Both expose the same public module `ScCrypto` with these shared declarations:

```lean
ScCrypto.sha256     : ByteArray → ByteArray
ScCrypto.sha256Hex  : ByteArray → String
ScCrypto.hmacSha256 : ByteArray → ByteArray → ByteArray
ScCrypto.hexLower   : ByteArray → String
ScCrypto.base64     : ByteArray → String
```

HMAC-SHA256, hex, and base64 are Lean in both packages; SHA-256 is pure Lean in
`sc-crypto-pure` and OpenSSL `EVP_Digest` in `sc-crypto-ffi`. A consumer chooses one
package by its Lake dependency and leaves `import ScCrypto` unchanged. Because the module
name is shared, the two packages cannot appear in one dependency graph; require exactly
one.

The packet-protection primitives cover HKDF-SHA256 (RFC 5869) with RFC 8446
`HKDF-Expand-Label` encoding, AEAD (`aes128Gcm`, `aes256Gcm`, `chacha20Poly1305`) with a
fixed 12-byte nonce and 16-byte tag, low-level header-protection blocks, and OS random
bytes. Validation failures return typed `CryptoError` values. The header-protection
blocks do not bake in QUIC sample offsets or header-mask logic; QUIC label strings, nonce
construction, and key updates stay in the consumer. RSA signing parses the PEM key in
process with OpenSSL EVP and selects PKCS#1 v1.5 padding with SHA-256; neither the key nor
the message leaves memory.

`sc-crypto-pure` is not constant-time and is not formally verified. Production packet
protection uses the OpenSSL-backed `sc-crypto-ffi` package.

## Use

```lean
require «sc-crypto-pure» from git "https://github.com/scidonia/sc-crypto-lean.git" @ "v0.3.0"
```

or

```lean
require «sc-crypto-ffi» from git "https://github.com/scidonia/sc-crypto-lean.git" @ "v0.3.0"
```

The FFI package's C archive is linked into a dependent's executables automatically; those
executables also add the OpenSSL library:

```lean
lean_exe myTool where
  root := `Main
  moreLinkArgs := #["-lcrypto"]
```

The pure package needs no native library. Packet-protection and RSA-signing consumers
require `sc-crypto-ffi` and add `-lcrypto` to their executables.

## Build and check

Through the flake, with no activated shell:

```bash
nix develop path:$PWD -c tests/gate/run.sh
```

The gate builds both packages, runs the shared vector check against each (FIPS 180-4
SHA-256, RFC 4231 HMAC-SHA256 including the 131-byte-key case, RFC 4648 base64), runs the
ffi-only `sc-crypto-vectors` check for the packet-protection primitives and RSA-SHA256
PKCS#1 v1.5 signing (RFC 5869 HKDF, NIST AES-GCM, RFC 8439 ChaCha20-Poly1305 and section
2.3 ChaCha20 block, FIPS-197 AES-ECB, RFC 9001 Appendix A initial secrets and
protected-packet values, RSA-SHA256 signatures cross-checked against OpenSSL with
malformed-PEM, wrong-key-shape, and signing-failure refusals, typed error cases, and OS
random bytes), and compares the two SHA-256 paths over random inputs at padding
boundaries.

## Verification

The vectors and the differential check pin byte-level behavior. No kernel-checked
refinement of any primitive is part of this release. The FFI package uses OpenSSL for
SHA-256, AEAD, the header-protection blocks, RSA-SHA256 PKCS#1 v1.5 signing, and OS
random bytes; its HMAC-SHA256 and HKDF-SHA256 constructions, hex, and base64 are Lean,
with HMAC-SHA256 and HKDF-SHA256 calling the OpenSSL-backed SHA-256.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`; the copyright holder is Scidonia Limited.
