import Lake
open Lake DSL

/-!
The pure-Lean crypto package: SHA-256, HMAC-SHA256, lowercase hex, and base64.

The public module is `ScCrypto`. The sibling `sc-crypto-ffi` package defines the same module
and shared declarations, plus additional ffi-only packet-protection primitives that this
package omits; a consumer requires exactly one of the two.

The check and hash executables are built on demand. The hash executable reads one message
argument and prints the SHA-256 and HMAC-SHA256 of it, so a differential script can compare this
package with the OpenSSL-backed sibling.
-/

package «sc-crypto-pure» where
  version := v!"0.1.0"
  description := "Pure Lean SHA-256, HMAC-SHA256, lowercase hex, and base64."
  keywords := #["sha256", "hmac", "base64", "crypto"]
  license := "Apache-2.0"
  fixedToolchain := true

@[default_target]
lean_lib ScCrypto where
  globs := #[.one `ScCrypto]

/-- The vector check: one PASS or FAIL line per case, nonzero on a mismatch. -/
lean_exe «sc-crypto-check» where
  root := `Main
  srcDir := "check"

/-- The differential probe: hashes one message argument and the key from
`SC_CRYPTO_HMAC_KEY`. -/
lean_exe «sc-crypto-hash» where
  root := `Hash
  srcDir := "check"
