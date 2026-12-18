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

private def blockMatches (keyHex nonceHex expectedHex : String)
    (counter : UInt32) : Bool :=
  let key := bytesOfHex keyHex
  let nonce := bytesOfHex nonceHex
  let expected := bytesOfHex expectedHex
  match ScCrypto.chacha20Block key nonce counter with
  | .ok bytes =>
    bytes.size == 64 && bytes == expected &&
      ScCrypto.hexLower bytes == expectedHex
  | .error _ => false

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  check "chacha20-block-rfc8439-2-3-2" <|
    blockMatches
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "000000090000004a00000000"
      ("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" ++
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
      1

  let count ← failures.get
  if count == 0 then
    IO.println "s3-chacha-vector: all cases passed"
    return 0
  else
    IO.println s!"s3-chacha-vector: {count} failure(s)"
    return 1
