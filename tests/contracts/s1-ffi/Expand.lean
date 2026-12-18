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

private def checkExpand (result : Except ScCrypto.CryptoError ByteArray)
    (length : Nat) (expected : String) : Bool :=
  match result with
  | .ok bytes => bytes.size == length && ScCrypto.hexLower bytes == expected
  | .error _ => false

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let prk1 := bytesOfHex "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
  let info1 := bytesOfHex "f0f1f2f3f4f5f6f7f8f9"
  check "hkdf-expand-rfc5869-case1" <|
    checkExpand (ScCrypto.hkdfExpand prk1 info1 42) 42
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

  let prk2 := bytesOfHex "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
  let info2 := bytesOfHex
    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
  check "hkdf-expand-rfc5869-case2" <|
    checkExpand (ScCrypto.hkdfExpand prk2 info2 82) 82
      "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"

  let prk3 := bytesOfHex "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
  check "hkdf-expand-rfc5869-case3" <|
    checkExpand (ScCrypto.hkdfExpand prk3 ByteArray.empty 42) 42
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"

  let count ← failures.get
  if count == 0 then
    IO.println "s1-expand: all cases passed"
    return 0
  else
    IO.println s!"s1-expand: {count} failure(s)"
    return 1
