import Lake
open Lake DSL

package «s2-ffi» where
  version := v!"0.0.0"

require «sc-crypto-ffi» from "../../../packages/sc-crypto-ffi"

/-- The OpenSSL library the FFI package's bridge needs. -/
def opensslLinkArgs : Array String := #["-lcrypto"]

lean_exe «s2-control» where
  root := `Control
  moreLinkArgs := opensslLinkArgs

lean_exe «s2-vectors» where
  root := `Vectors
  moreLinkArgs := opensslLinkArgs

lean_exe «s2-roundtrip» where
  root := `RoundTrip
  moreLinkArgs := opensslLinkArgs

lean_exe «s2-reject» where
  root := `Reject
  moreLinkArgs := opensslLinkArgs

lean_exe «s2-lengths» where
  root := `Lengths
  moreLinkArgs := opensslLinkArgs
