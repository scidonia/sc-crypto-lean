import Lake
open Lake DSL

package «s6-pure» where
  version := v!"0.0.0"

require «sc-crypto-pure» from "../../../packages/sc-crypto-pure"

lean_exe «s6-pure-control» where
  root := `Control

lean_exe «s6-pure-refuse» where
  root := `Refuse
