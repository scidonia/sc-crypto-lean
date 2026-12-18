import Lake
open Lake DSL

package «s1-ffi» where
  version := v!"0.0.0"

require «sc-crypto-ffi» from "../../../packages/sc-crypto-ffi"

/-- The OpenSSL library the FFI package's bridge needs. -/
def opensslLinkArgs : Array String := #["-lcrypto"]

lean_exe «s1-control» where
  root := `Control
  moreLinkArgs := opensslLinkArgs

lean_exe «s1-err» where
  root := `Err
  moreLinkArgs := opensslLinkArgs

lean_exe «s1-extract» where
  root := `Extract
  moreLinkArgs := opensslLinkArgs

lean_exe «s1-expand» where
  root := `Expand
  moreLinkArgs := opensslLinkArgs

lean_exe «s1-label» where
  root := `Label
  moreLinkArgs := opensslLinkArgs

lean_exe «s1-output-limit» where
  root := `OutputLimit
  moreLinkArgs := opensslLinkArgs

lean_exe «s1-label-context-limit» where
  root := `LabelContextLimit
  moreLinkArgs := opensslLinkArgs
