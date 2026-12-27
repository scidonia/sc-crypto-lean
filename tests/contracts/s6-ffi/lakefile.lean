import Lake
open Lake DSL

package «s6-ffi» where
  version := v!"0.0.0"

require «sc-crypto-ffi» from "../../../packages/sc-crypto-ffi"

/-- The OpenSSL library the FFI package's bridge needs. -/
def opensslLinkArgs : Array String := #["-lcrypto"]

lean_exe «s6-ffi-control» where
  root := `Control
  moreLinkArgs := opensslLinkArgs

lean_exe «s6-surface» where
  root := `Surface
  moreLinkArgs := opensslLinkArgs

lean_exe «s6-vectors» where
  root := `Vectors
  moreLinkArgs := opensslLinkArgs

lean_exe «s6-malformed» where
  root := `MalformedPem
  moreLinkArgs := opensslLinkArgs

lean_exe «s6-wrong-shape» where
  root := `WrongShape
  moreLinkArgs := opensslLinkArgs

lean_exe «s6-sign-failure» where
  root := `SignFailure
  moreLinkArgs := opensslLinkArgs
