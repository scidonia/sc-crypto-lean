# sc-crypto-lean

SHA-256, HMAC-SHA256, lowercase hex, and base64 for Lean 4, in two interchangeable packages.

| Package | SHA-256 | Native dependency |
| --- | --- | --- |
| `sc-crypto-pure` | Pure Lean | None |
| `sc-crypto-ffi` | OpenSSL `EVP_Digest` | `libcrypto` |

Both expose the same public module `ScCrypto` with the same declarations:

```lean
ScCrypto.sha256     : ByteArray → ByteArray
ScCrypto.sha256Hex  : ByteArray → String
ScCrypto.hmacSha256 : ByteArray → ByteArray → ByteArray
ScCrypto.hexLower   : ByteArray → String
ScCrypto.base64     : ByteArray → String
```

HMAC-SHA256, hex, and base64 are Lean in both packages; only SHA-256 differs. A consumer
chooses one package by its Lake dependency and leaves `import ScCrypto` unchanged. Because the
module name is shared, the two packages cannot appear in one dependency graph; require exactly
one.

## Use

```lean
require «sc-crypto-pure» from git "https://github.com/scidonia/sc-crypto-lean.git" @ "v0.1.0"
```

or

```lean
require «sc-crypto-ffi» from git "https://github.com/scidonia/sc-crypto-lean.git" @ "v0.1.0"
```

The FFI package's C archive is linked into a dependent's executables automatically; those
executables also add the OpenSSL library:

```lean
lean_exe myTool where
  root := `Main
  moreLinkArgs := #["-lcrypto"]
```

The pure package needs no native library.

## Build and check

Through the flake, with no activated shell:

```bash
nix develop path:$PWD -c tests/gate/run.sh
```

The gate builds both packages, runs the same vector check against each (FIPS 180-4 SHA-256,
RFC 4231 HMAC-SHA256 including the 131-byte-key case, RFC 4648 base64), and compares the two
SHA-256 paths over random inputs at padding boundaries.

## Verification

The vectors and the differential check pin byte-level behavior. The pure implementation is not
formally verified; no kernel-checked refinement of SHA-256 is part of this release. The FFI
package uses OpenSSL for SHA-256, while its HMAC construction, hex, and base64 remain Lean.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`; the copyright holder is Scidonia Limited.
