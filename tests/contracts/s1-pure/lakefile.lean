import Lake
open Lake DSL

package «s1-pure» where
  version := v!"0.0.0"

require «sc-crypto-pure» from "../../../packages/sc-crypto-pure"

lean_exe «pure-control» where
  root := `Control

lean_exe «pure-refuse» where
  root := `Refuse
