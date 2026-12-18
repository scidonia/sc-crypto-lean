import ScCrypto

private def bytesRange (start count : Nat) : ByteArray := Id.run do
  let mut out : ByteArray := .empty
  for i in [0:count] do
    out := out.push (UInt8.ofNat (start + i))
  return out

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

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let ikm1 := bytesOfHex (String.join (List.replicate 22 "0b"))
  let salt1 := bytesOfHex "000102030405060708090a0b0c"
  let prk1 := ScCrypto.hexLower (ScCrypto.hkdfExtract salt1 ikm1)
  IO.println s!"RFC 5869 case 1 PRK: {prk1}"
  check "hkdf-extract-rfc5869-case1" <|
    prk1 == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"

  let ikm2 := bytesRange 0 80
  let salt2 := bytesRange 96 80
  let prk2 := ScCrypto.hexLower (ScCrypto.hkdfExtract salt2 ikm2)
  IO.println s!"RFC 5869 case 2 PRK: {prk2}"
  check "hkdf-extract-rfc5869-case2" <|
    prk2 == "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"

  let prk3 := ScCrypto.hexLower (ScCrypto.hkdfExtract ByteArray.empty ikm1)
  IO.println s!"RFC 5869 case 3 PRK: {prk3}"
  check "hkdf-extract-rfc5869-case3" <|
    prk3 == "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"

  let count ← failures.get
  if count == 0 then
    IO.println "s1-extract: all cases passed"
    return 0
  else
    IO.println s!"s1-extract: {count} failure(s)"
    return 1
