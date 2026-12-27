import Lake
open Lake DSL

/-!
The OpenSSL-backed crypto package: SHA-256, AEAD (AES-128-GCM, AES-256-GCM,
ChaCha20-Poly1305), header-protection blocks (one AES-ECB block and the RFC 8439
ChaCha20 block), RSA-SHA256 PKCS#1 v1.5 signing from a PEM private key, and OS random
bytes (`RAND_bytes`) come from OpenSSL, while HMAC-SHA256, HKDF-SHA256, lowercase hex,
and base64 are Lean.

The public module is `ScCrypto`. Its SHA-256, HMAC-SHA256, hex, and base64 declarations
match `sc-crypto-pure`; HKDF-SHA256, AEAD, header-protection blocks, RSA signing, OS
random bytes, and `CryptoError` exist only here. A consumer adds `-lcrypto` to the
executables that link this library so the OpenSSL symbols resolve.
Lake links the bridge archive into a dependent's executables from the `extern_lib`
declaration.
-/

package «sc-crypto-ffi» where
  version := v!"0.2.0"
  description := "OpenSSL-backed SHA-256, AEAD, header-protection blocks, RSA-SHA256 PKCS#1 v1.5 signing, and OS random bytes with Lean HMAC-SHA256, HKDF-SHA256, hex, and base64."
  keywords := #["sha256", "hmac", "hkdf", "aead", "aes-gcm", "chacha20-poly1305", "aes-ecb", "chacha20", "rsa", "pkcs1v15", "rsa-signing", "random-bytes", "base64", "crypto", "openssl"]
  license := "Apache-2.0"
  fixedToolchain := true

@[default_target]
lean_lib ScCrypto where
  globs := #[.one `ScCrypto]

/-- The OpenSSL bridge: `EVP_Digest` SHA-256, `EVP` AEAD, header-protection block,
RSA-SHA256 PKCS#1 v1.5 signing, and `RAND_bytes` entry points over `ByteArray`. -/
extern_lib sc_crypto pkg := do
  let includeLean ← getLeanIncludeDir
  let shaSrc ← inputFile (pkg.dir / "c" / "sha256.c") true
  let shaObj ← buildO (pkg.buildDir / "c" / "sha256.o") shaSrc
    #["-fPIC", s!"-I{includeLean}"] #["-O2"]
  let aeadSrc ← inputFile (pkg.dir / "c" / "aead.c") true
  let aeadObj ← buildO (pkg.buildDir / "c" / "aead.o") aeadSrc
    #["-fPIC", s!"-I{includeLean}"] #["-O2"]
  let headerSrc ← inputFile (pkg.dir / "c" / "header_protection.c") true
  let headerObj ← buildO (pkg.buildDir / "c" / "header_protection.o") headerSrc
    #["-fPIC", s!"-I{includeLean}"] #["-O2"]
  let randomSrc ← inputFile (pkg.dir / "c" / "random.c") true
  let randomObj ← buildO (pkg.buildDir / "c" / "random.o") randomSrc
    #["-fPIC", s!"-I{includeLean}"] #["-O2"]
  let rsaSrc ← inputFile (pkg.dir / "c" / "rsa.c") true
  let rsaObj ← buildO (pkg.buildDir / "c" / "rsa.o") rsaSrc
    #["-fPIC", s!"-I{includeLean}"] #["-O2"]
  buildStaticLib (pkg.buildDir / "lib" / nameToStaticLib "sc_crypto") #[shaObj, aeadObj, headerObj, randomObj, rsaObj]

/-- The OpenSSL library the bridge needs. -/
def opensslLinkArgs : Array String := #["-lcrypto"]

/-- The vector check: one PASS or FAIL line per case, nonzero on a mismatch. -/
lean_exe «sc-crypto-check» where
  root := `Main
  srcDir := "check"
  moreLinkObjs := #[sc_crypto]
  moreLinkArgs := opensslLinkArgs

/-- The ffi-only vector check for the packet-protection primitives: one PASS or FAIL
line per case, nonzero on a mismatch. -/
lean_exe «sc-crypto-vectors» where
  root := `Vectors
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
