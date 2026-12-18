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

private def patternedBytes (n seed : Nat) : ByteArray := Id.run do
  let mut out := ByteArray.empty
  for i in [0:n] do
    out := out.push (UInt8.ofNat ((i * 37 + seed) % 256))
  return out

private def roundTripOk (alg : ScCrypto.AeadAlgorithm) (key nonce aad plaintext : ByteArray) :
    Bool :=
  match ScCrypto.aeadSeal alg key nonce aad plaintext with
  | .ok sealed =>
    sealed.size == plaintext.size + 16 &&
      (match ScCrypto.aeadOpen alg key nonce aad sealed with
       | .ok recovered =>
         recovered.size == plaintext.size && recovered == plaintext
       | .error _ => false)
  | .error _ => false

private def algorithmOk (alg : ScCrypto.AeadAlgorithm) (key : ByteArray) : Bool :=
  let nonce := patternedBytes 12 3
  let aadFixed := bytesOfHex "aabbccddeeff00112233445566778899aabbccdd"
  let aads : List ByteArray := [ByteArray.empty, aadFixed]
  let lengths : List Nat := [0, 1, 15, 16, 17, 64]
  lengths.all fun n =>
    let plaintext := patternedBytes n 5
    aads.all fun aad => roundTripOk alg key nonce aad plaintext

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  check "aead-roundtrip-aes128gcm" <|
    algorithmOk .aes128Gcm (patternedBytes 16 21)
  check "aead-roundtrip-aes256gcm" <|
    algorithmOk .aes256Gcm (patternedBytes 32 22)
  check "aead-roundtrip-chacha20poly1305" <|
    algorithmOk .chacha20Poly1305 (patternedBytes 32 23)

  let count ← failures.get
  if count == 0 then
    IO.println "s2-roundtrip: all cases passed"
    return 0
  else
    IO.println s!"s2-roundtrip: {count} failure(s)"
    return 1
