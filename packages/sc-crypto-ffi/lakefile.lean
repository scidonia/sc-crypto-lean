import Lake
open Lake DSL

/-!
The OpenSSL-backed crypto package: SHA-256 comes from OpenSSL, while HMAC-SHA256, lowercase
hex, and base64 are Lean.

The public module is `ScCrypto`, identical to the pure sibling's. A consumer requires
`sc-crypto-ffi` instead of `sc-crypto-pure` and changes nothing else; its executables add
`-lcrypto` so the OpenSSL symbols resolve. Lake links the bridge archive into a dependent's
executables from the `extern_lib` declaration.
-/

package «sc-crypto-ffi» where
  version := v!"0.1.0"
  description := "OpenSSL-backed SHA-256 with Lean HMAC-SHA256, hex, and base64."
  keywords := #["sha256", "hmac", "base64", "crypto", "openssl"]
  license := "Apache-2.0"
  fixedToolchain := true

@[default_target]
lean_lib ScCrypto where
  globs := #[.one `ScCrypto]

/-- The OpenSSL bridge: one C entry point that hashes a `ByteArray` with `EVP_Digest`. -/
extern_lib sc_crypto pkg := do
  let srcJob ← inputFile (pkg.dir / "c" / "sha256.c") true
  let oJob ← buildO (pkg.buildDir / "c" / "sha256.o") srcJob
    #["-fPIC", s!"-I{← getLeanIncludeDir}"] #["-O2"]
  buildStaticLib (pkg.buildDir / "lib" / nameToStaticLib "sc_crypto") #[oJob]

/-- The OpenSSL library the bridge needs. -/
def opensslLinkArgs : Array String := #["-lcrypto"]

/-- The vector check: one PASS or FAIL line per case, nonzero on a mismatch. -/
lean_exe «sc-crypto-check» where
  root := `Main
  srcDir := "check"
  moreLinkObjs := #[sc_crypto]
  moreLinkArgs := opensslLinkArgs

/-- The differential probe: hashes one message argument and the key from
`SC_CRYPTO_HMAC_KEY`. -/
lean_exe «sc-crypto-hash» where
  root := `Hash
  srcDir := "check"
  moreLinkObjs := #[sc_crypto]
  moreLinkArgs := opensslLinkArgs
