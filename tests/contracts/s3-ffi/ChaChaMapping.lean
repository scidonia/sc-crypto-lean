import ScCrypto

private def bytesOfHex (s : String) : ByteArray := Id.run do
  let hexNibble (c : Char) : Nat :=
    let n := c.toNat
    if n >= 48 && n <= 57 then n - 48
    else if n >= 97 && n <= 102 then n - 97 + 10
    else if n >= 65 && n <= 70 then n - 65 + 10
    else 0
  let chars := s.toList.toArray
  let mut out : ByteArray := .empty
  let mut i := 0
  while i + 1 < chars.size do
    let hi := hexNibble chars[i]!
    let lo := hexNibble chars[i + 1]!
    out := out.push (UInt8.ofNat (hi * 16 + lo))
    i := i + 2
  return out

private def blockHex (key nonce : ByteArray) (counter : UInt32) : Option String :=
  match ScCrypto.chacha20Block key nonce counter with
  | .ok bytes => if bytes.size == 64 then some (ScCrypto.hexLower bytes) else none
  | .error _ => none

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let key :=
    bytesOfHex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  let nonce := bytesOfHex "0102030405060708090a0b0c"
  let expected0 :=
    "71697600d3c41324afe44434cbf070329c35514249afdbdaf9cd22e5a71990ef" ++
      "8b7287920f85b9a2bf8b438aabe9a170afe0aa8efca43d84e9de8d96c44cef41"
  let expectedLe32 :=
    "66f9a04b2b808dc2f97571e04aa7beb74b36de19a741fbb360abdbdb938a874d" ++
      "4dac73fad6b03fd3bc24c1d99b5a149dcb62654dd6a4e704a013e6803f1a3f5b"
  let got0 := blockHex key nonce 0
  let gotLe32 := blockHex key nonce 16909060
  let outputsDiffer := got0.isSome && gotLe32.isSome && got0 != gotLe32

  check "chacha20-block-counter0-nonce-map" <|
    got0 == some expected0 && outputsDiffer
  check "chacha20-block-counter-le32-nonce-map" <|
    gotLe32 == some expectedLe32 && outputsDiffer

  let count ← failures.get
  if count == 0 then
    IO.println "s3-chacha-mapping: all cases passed"
    return 0
  else
    IO.println s!"s3-chacha-mapping: {count} failure(s)"
    return 1
