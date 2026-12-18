import Lake
open Lake DSL System

package «s4-ffi» where
  version := v!"0.0.0"

require «sc-crypto-ffi» from "../../../packages/sc-crypto-ffi"

def opensslLinkArgs : Array String := #["-lcrypto"]
def wrapLinkArgs : Array String := opensslLinkArgs.push "-Wl,--wrap=RAND_bytes"

target wrapFail pkg : FilePath := do
  let src ← inputFile (pkg.dir / "wrap_fail.c") true
  buildO (pkg.buildDir / "c" / "wrap_fail.o") src #["-fPIC"]

target wrapSentinel pkg : FilePath := do
  let src ← inputFile (pkg.dir / "wrap_sentinel.c") true
  buildO (pkg.buildDir / "c" / "wrap_sentinel.o") src #["-fPIC"]

lean_exe «s4-control» where
  root := `Control
  moreLinkArgs := opensslLinkArgs

lean_exe «s4-lengths» where
  root := `Lengths
  moreLinkArgs := opensslLinkArgs

lean_exe «s4-nondet» where
  root := `NonDet
  moreLinkArgs := opensslLinkArgs

lean_exe «s4-draw» where
  root := `Draw
  moreLinkArgs := opensslLinkArgs

lean_exe «s4-zero» where
  root := `Zero
  moreLinkObjs := #[wrapFail]
  moreLinkArgs := wrapLinkArgs

lean_exe «s4-entropy» where
  root := `Entropy
  moreLinkObjs := #[wrapFail]
  moreLinkArgs := wrapLinkArgs

lean_exe «s4-wrap-sentinel» where
  root := `WrapSentinel
  moreLinkObjs := #[wrapSentinel]
  moreLinkArgs := wrapLinkArgs

lean_exe «s4-overlimit» where
  root := `OverLimit
  moreLinkArgs := opensslLinkArgs
