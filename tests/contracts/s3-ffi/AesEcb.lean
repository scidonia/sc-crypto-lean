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

private def encryptMatches (keyHex blockHex expectedHex : String) : Bool :=
  let key := bytesOfHex keyHex
  let block := bytesOfHex blockHex
  let expected := bytesOfHex expectedHex
  match ScCrypto.aesEcbEncryptBlock key block with
  | .ok bytes =>
    bytes.size == 16 && bytes == expected &&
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

  check "aes-ecb-fips197-c1" <|
    encryptMatches
      "000102030405060708090a0b0c0d0e0f"
      "00112233445566778899aabbccddeeff"
      "69c4e0d86a7b0430d8cdb78070b4c55a"
  check "aes-ecb-fips197-c3" <|
    encryptMatches
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "00112233445566778899aabbccddeeff"
      "8ea2b7ca516745bfeafc49904b496089"
  check "aes-ecb-sp800-38a-f1-1" <|
    encryptMatches
      "2b7e151628aed2a6abf7158809cf4f3c"
      "6bc1bee22e409f96e93d7e117393172a"
      "3ad77bb40d7a3660a89ecaf32466ef97"

  let count ← failures.get
  if count == 0 then
    IO.println "s3-aes-ecb: all cases passed"
    return 0
  else
    IO.println s!"s3-aes-ecb: {count} failure(s)"
    return 1
