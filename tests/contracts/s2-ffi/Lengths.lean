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

private def isKeyErr (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidKeyLength => true
  | _ => false

private def isNonceErr (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidNonceLength => true
  | _ => false

private def isCiphertextErr (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidCiphertextLength => true
  | _ => false

private def runAlgorithm (check : String → Bool → IO Unit) (algName : String)
    (alg : ScCrypto.AeadAlgorithm) (requiredKeyLength : Nat) : IO Unit := do
  let key := patternedBytes requiredKeyLength 31
  let nonce := patternedBytes 12 33
  let aad := bytesOfHex "aabbccddeeff00112233445566778899aabbccdd"
  let plaintext := patternedBytes 5 35
  let emptyCiphertext := ByteArray.empty

  let tagOnlyResult := ScCrypto.aeadSeal alg key nonce ByteArray.empty ByteArray.empty
  let tagOnly : ByteArray :=
    match tagOnlyResult with
    | .ok bytes => bytes
    | .error _ => patternedBytes 16 44

  let wrongKeyLengths : List Nat := [0, requiredKeyLength - 1, requiredKeyLength + 1]
  let sealKeyOk :=
    wrongKeyLengths.all fun n =>
      isKeyErr (ScCrypto.aeadSeal alg (patternedBytes n 91) nonce aad plaintext)
  let openKeyOk :=
    wrongKeyLengths.all fun n =>
      isKeyErr (ScCrypto.aeadOpen alg (patternedBytes n 91) nonce aad tagOnly)

  let wrongNonceLengths : List Nat := [0, 11, 13, 16]
  let sealNonceOk :=
    wrongNonceLengths.all fun n =>
      isNonceErr (ScCrypto.aeadSeal alg key (patternedBytes n 55) aad plaintext)
  let openNonceOk :=
    wrongNonceLengths.all fun n =>
      isNonceErr (ScCrypto.aeadOpen alg key (patternedBytes n 55) aad tagOnly)

  let shortLengths : List Nat := [0, 1, 15]
  let shortCiphertextOk :=
    shortLengths.all fun n =>
      isCiphertextErr
        (ScCrypto.aeadOpen alg key nonce aad (patternedBytes n 77))

  let tagOnlyEmptyOk :=
    match tagOnlyResult with
    | .ok bytes =>
      bytes.size == 16 &&
        (match ScCrypto.aeadOpen alg key nonce ByteArray.empty bytes with
         | .ok recovered => recovered.size == 0 && recovered == ByteArray.empty
         | .error _ => false)
    | .error _ => false

  let precedenceKeyOk :=
    isKeyErr
        (ScCrypto.aeadSeal alg (patternedBytes (requiredKeyLength + 1) 92)
          (patternedBytes 5 93) aad plaintext) &&
      isKeyErr
        (ScCrypto.aeadOpen alg (patternedBytes (requiredKeyLength + 1) 92) nonce aad
          emptyCiphertext)
  let precedenceNonceOk :=
    isNonceErr
      (ScCrypto.aeadOpen alg key (patternedBytes 5 93) aad emptyCiphertext)

  check s!"aead-lengths-{algName}-seal-key" sealKeyOk
  check s!"aead-lengths-{algName}-open-key" openKeyOk
  check s!"aead-lengths-{algName}-seal-nonce" sealNonceOk
  check s!"aead-lengths-{algName}-open-nonce" openNonceOk
  check s!"aead-lengths-{algName}-short-ciphertext" shortCiphertextOk
  check s!"aead-lengths-{algName}-tag-only-empty" tagOnlyEmptyOk
  check s!"aead-lengths-{algName}-precedence-key" precedenceKeyOk
  check s!"aead-lengths-{algName}-precedence-nonce" precedenceNonceOk

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  runAlgorithm check "aes128gcm" .aes128Gcm 16
  runAlgorithm check "aes256gcm" .aes256Gcm 32
  runAlgorithm check "chacha20poly1305" .chacha20Poly1305 32

  let count ← failures.get
  if count == 0 then
    IO.println "s2-lengths: all cases passed"
    return 0
  else
    IO.println s!"s2-lengths: {count} failure(s)"
    return 1
