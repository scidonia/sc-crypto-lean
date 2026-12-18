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

private def flipByte (bytes : ByteArray) (index : Nat) : ByteArray := Id.run do
  let mut out := ByteArray.empty
  for i in [0:bytes.size] do
    if i == index then
      out := out.push (bytes[i]! ^^^ 0xff)
    else
      out := out.push bytes[i]!
  return out

private def isAuthFail (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .authenticationFailed => true
  | _ => false

private def runAlgorithm (check : String → Bool → IO Unit) (algName : String)
    (alg : ScCrypto.AeadAlgorithm) (key : ByteArray) : IO Unit := do
  let nonce := patternedBytes 12 7
  let aad := bytesOfHex "aabbccddeeff00112233445566778899aabbccdd"
  let plaintext := patternedBytes 23 11
  match ScCrypto.aeadSeal alg key nonce aad plaintext with
  | .error _ =>
    for suffix in ["bad-tag", "tampered-ciphertext", "tampered-aad", "wrong-key",
        "wrong-nonce", "empty-pt-bad-tag"] do
      check s!"aead-authfail-{algName}-{suffix}" false
  | .ok sealed =>
    let badTagOk :=
      isAuthFail (ScCrypto.aeadOpen alg key nonce aad (flipByte sealed (sealed.size - 1)))
    let tamperedCiphertextOk :=
      isAuthFail (ScCrypto.aeadOpen alg key nonce aad (flipByte sealed 0))
    let tamperedAadOk :=
      isAuthFail (ScCrypto.aeadOpen alg key nonce (flipByte aad 0) sealed)
    let wrongKeyOk :=
      isAuthFail (ScCrypto.aeadOpen alg (flipByte key 0) nonce aad sealed)
    let wrongNonceOk :=
      isAuthFail (ScCrypto.aeadOpen alg key (flipByte nonce 0) aad sealed)
    let emptyPtBadTagOk :=
      match ScCrypto.aeadSeal alg key nonce ByteArray.empty ByteArray.empty with
      | .ok emptySealed =>
        emptySealed.size == 16 &&
          isAuthFail (ScCrypto.aeadOpen alg key nonce ByteArray.empty
            (flipByte emptySealed 15))
      | .error _ => false
    check s!"aead-authfail-{algName}-bad-tag" badTagOk
    check s!"aead-authfail-{algName}-tampered-ciphertext" tamperedCiphertextOk
    check s!"aead-authfail-{algName}-tampered-aad" tamperedAadOk
    check s!"aead-authfail-{algName}-wrong-key" wrongKeyOk
    check s!"aead-authfail-{algName}-wrong-nonce" wrongNonceOk
    check s!"aead-authfail-{algName}-empty-pt-bad-tag" emptyPtBadTagOk

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  runAlgorithm check "aes128gcm" .aes128Gcm (patternedBytes 16 31)
  runAlgorithm check "aes256gcm" .aes256Gcm (patternedBytes 32 32)
  runAlgorithm check "chacha20poly1305" .chacha20Poly1305 (patternedBytes 32 33)

  let count ← failures.get
  if count == 0 then
    IO.println "s2-reject: all cases passed"
    return 0
  else
    IO.println s!"s2-reject: {count} failure(s)"
    return 1
