import Lake
open Lake DSL

package «s3-ffi» where
  version := v!"0.0.0"

require «sc-crypto-ffi» from "../../../packages/sc-crypto-ffi"

/-- The OpenSSL library the FFI package's bridge needs. -/
def opensslLinkArgs : Array String := #["-lcrypto"]

lean_exe «s3-control» where
  root := `Control
  moreLinkArgs := opensslLinkArgs

lean_exe «s3-aes-ecb» where
  root := `AesEcb
  moreLinkArgs := opensslLinkArgs

lean_exe «s3-chacha-vector» where
  root := `ChaChaVector
  moreLinkArgs := opensslLinkArgs

lean_exe «s3-chacha-mapping» where
  root := `ChaChaMapping
  moreLinkArgs := opensslLinkArgs

lean_exe «s3-aes-errors» where
  root := `AesErrors
  moreLinkArgs := opensslLinkArgs

lean_exe «s3-chacha-errors» where
  root := `ChaChaErrors
  moreLinkArgs := opensslLinkArgs

lean_exe «s3-surface» where
  root := `Surface
  moreLinkArgs := opensslLinkArgs

lean_exe «s3-refuse-headermask» where
  root := `NoHeaderMask
  moreLinkArgs := opensslLinkArgs
