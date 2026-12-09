import ScCrypto

/-!
The `ScCrypto` vector check. It is compiled once against `sc-crypto-pure` and once against
`sc-crypto-ffi`, so the same cases pin both implementations and the shared surface.
-/

private def hexNibble (c : Char) : Nat :=
  let n := c.toNat
  if n >= 48 && n <= 57 then n - 48
  else if n >= 97 && n <= 102 then n - 97 + 10
  else if n >= 65 && n <= 70 then n - 65 + 10
  else 0

private def bytesOfHex (s : String) : ByteArray := Id.run do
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

  -- SHA-256, FIPS 180-4 examples.
  check "sha256-empty" <|
    ScCrypto.sha256Hex .empty ==
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  check "sha256-abc" <|
    ScCrypto.sha256Hex "abc".toUTF8 ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  check "sha256-two-block" <|
    ScCrypto.sha256Hex
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".toUTF8 ==
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"

  -- HMAC-SHA256, RFC 4231 cases 1, 2, 6, and 7. Case 6 hashes a 131-byte key, exercising the
  -- long-key normalization; case 7 does the same with a long message.
  let key1 := bytesOfHex (String.join (List.replicate 20 "0b"))
  check "hmac-rfc4231-1" <|
    ScCrypto.hexLower (ScCrypto.hmacSha256 key1 "Hi There".toUTF8) ==
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
  check "hmac-rfc4231-2" <|
    ScCrypto.hexLower (ScCrypto.hmacSha256 "Jefe".toUTF8
      "what do ya want for nothing?".toUTF8) ==
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
  let longKey := bytesOfHex (String.join (List.replicate 131 "aa"))
  check "hmac-rfc4231-6" <|
    ScCrypto.hexLower (ScCrypto.hmacSha256 longKey
      "Test Using Larger Than Block-Size Key - Hash Key First".toUTF8) ==
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
  check "hmac-rfc4231-7" <|
    ScCrypto.hexLower (ScCrypto.hmacSha256 longKey
      ("This is a test using a larger than block-size key and a larger than block-size data. " ++
        "The key needs to be hashed before being used by the HMAC algorithm.").toUTF8) ==
      "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"

  -- Base64, RFC 4648 examples.
  check "base64-empty" (ScCrypto.base64 .empty == "")
  check "base64-f" (ScCrypto.base64 "f".toUTF8 == "Zg==")
  check "base64-fo" (ScCrypto.base64 "fo".toUTF8 == "Zm8=")
  check "base64-foo" (ScCrypto.base64 "foo".toUTF8 == "Zm9v")
  check "base64-foob" (ScCrypto.base64 "foob".toUTF8 == "Zm9vYg==")
  check "base64-fooba" (ScCrypto.base64 "fooba".toUTF8 == "Zm9vYmE=")
  check "base64-foobar" (ScCrypto.base64 "foobar".toUTF8 == "Zm9vYmFy")

  let count ← failures.get
  if count == 0 then
    IO.println "sc-crypto-check: all cases passed"
    return 0
  else
    IO.println s!"sc-crypto-check: {count} failure(s)"
    return 1

