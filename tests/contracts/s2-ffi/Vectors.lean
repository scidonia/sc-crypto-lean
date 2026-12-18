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

private def sealMatches (result : Except ScCrypto.CryptoError ByteArray)
    (expectedHex : String) : Bool :=
  let expected := bytesOfHex expectedHex
  match result with
  | .ok bytes =>
    bytes.size == expected.size && bytes == expected &&
      ScCrypto.hexLower bytes == expectedHex
  | .error _ => false

private def vectorOk (alg : ScCrypto.AeadAlgorithm)
    (keyHex nonceHex aadHex plaintextHex sealedHex : String) : Bool :=
  let key := bytesOfHex keyHex
  let nonce := bytesOfHex nonceHex
  let aad := bytesOfHex aadHex
  let plaintext := bytesOfHex plaintextHex
  let sealedResult := ScCrypto.aeadSeal alg key nonce aad plaintext
  let sealOk :=
    match sealedResult with
    | .ok bytes =>
      bytes.size == plaintext.size + 16 && sealMatches sealedResult sealedHex
    | .error _ => false
  let openOk :=
    match sealedResult with
    | .ok sealed =>
      match ScCrypto.aeadOpen alg key nonce aad sealed with
      | .ok recovered =>
        recovered.size == plaintext.size && recovered == plaintext
      | .error _ => false
    | .error _ => false
  sealOk && openOk

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let aes128Key := "00000000000000000000000000000000"
  let aes256Key :=
    "0000000000000000000000000000000000000000000000000000000000000000"
  let zeroNonce := "000000000000000000000000"
  let nonce3 := "cafebabefacedbaddecaf888"
  let aad3 := "feedfacedeadbeeffeedfacedeadbeefabaddad2"
  let plaintext3 :=
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" ++
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
  let key5 :=
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
  let chachaKey5 :=
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
  let chachaNonce6 := "070000004041424344454647"
  let chachaAad6 := "50515253c0c1c2c3c4c5c6c7"
  let chachaPlaintext6 :=
    "4c616469657320616e642047656e746c656d656e206f662074686520636c617373" ++
      "206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c" ++
      "79206f6e652074697020666f7220746865206675747572652c2073756e73637265" ++
      "656e20776f756c642062652069742e"

  check "aead-aes128gcm-nist-tc1" <|
    vectorOk .aes128Gcm aes128Key zeroNonce "" ""
      "58e2fccefa7e3061367f1d57a4e7455a"
  check "aead-aes128gcm-nist-tc2" <|
    vectorOk .aes128Gcm aes128Key zeroNonce ""
      "00000000000000000000000000000000"
      "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
  check "aead-aes128gcm-nist-tc4" <|
    vectorOk .aes128Gcm "feffe9928665731c6d6a8f9467308308" nonce3 aad3 plaintext3
      ("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e" ++
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc" ++
        "3221a5db94fae95ae7121a47")
  check "aead-aes256gcm-nist-tc13" <|
    vectorOk .aes256Gcm aes256Key zeroNonce "" ""
      "530f8afbc74536b9a963b4f1c4cb738b"
  check "aead-aes256gcm-nist-tc16" <|
    vectorOk .aes256Gcm key5 nonce3 aad3 plaintext3
      ("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" ++
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece" ++
        "0f4e1768cddf8853bb2d551b")
  check "aead-chacha20poly1305-rfc8439-2-8-2" <|
    vectorOk .chacha20Poly1305 chachaKey5 chachaNonce6 chachaAad6 chachaPlaintext6
      ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" ++
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" ++
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" ++
        "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd060" ++
        "0691")
  check "aead-chacha20poly1305-empty" <|
    vectorOk .chacha20Poly1305 chachaKey5 chachaNonce6 "" ""
      "a0784d7a4716f3feb4f64e7f4b39bf04"

  let count ← failures.get
  if count == 0 then
    IO.println "s2-vectors: all cases passed"
    return 0
  else
    IO.println s!"s2-vectors: {count} failure(s)"
    return 1
