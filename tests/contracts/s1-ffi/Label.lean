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

private def checkLabel (result : Except ScCrypto.CryptoError ByteArray)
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

  let initialSecret :=
    bytesOfHex "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
  let clientSecret :=
    bytesOfHex "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
  let serverSecret :=
    bytesOfHex "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"

  check "hkdf-label-client-in" <|
    checkLabel (ScCrypto.hkdfExpandLabel initialSecret "client in" ByteArray.empty 32) 32
      "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
  check "hkdf-label-server-in" <|
    checkLabel (ScCrypto.hkdfExpandLabel initialSecret "server in" ByteArray.empty 32) 32
      "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
  check "hkdf-label-client-quic-key" <|
    checkLabel (ScCrypto.hkdfExpandLabel clientSecret "quic key" ByteArray.empty 16) 16
      "1f369613dd76d5467730efcbe3b1a22d"
  check "hkdf-label-client-quic-iv" <|
    checkLabel (ScCrypto.hkdfExpandLabel clientSecret "quic iv" ByteArray.empty 12) 12
      "fa044b2f42a3fd3b46fb255c"
  check "hkdf-label-client-quic-hp" <|
    checkLabel (ScCrypto.hkdfExpandLabel clientSecret "quic hp" ByteArray.empty 16) 16
      "9f50449e04a0e810283a1e9933adedd2"
  check "hkdf-label-server-quic-key" <|
    checkLabel (ScCrypto.hkdfExpandLabel serverSecret "quic key" ByteArray.empty 16) 16
      "cf3a5331653c364c88f0f379b6067e37"
  check "hkdf-label-server-quic-iv" <|
    checkLabel (ScCrypto.hkdfExpandLabel serverSecret "quic iv" ByteArray.empty 12) 12
      "0ac1493ca1905853b0bba03e"
  check "hkdf-label-server-quic-hp" <|
    checkLabel (ScCrypto.hkdfExpandLabel serverSecret "quic hp" ByteArray.empty 16) 16
      "c206b8d9b9f0f37644430b490eeaa314"

  let prk1 :=
    bytesOfHex "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
  let ctx := bytesOfHex "01020304"
  check "hkdf-label-nonempty-context" <|
    checkLabel (ScCrypto.hkdfExpandLabel prk1 "ctx test" ctx 32) 32
      "e4fccfb4f05f6332fd33bb0bfe8deaec1efa1f0d5382b1582811c7e491122a68"

  let count ← failures.get
  if count == 0 then
    IO.println "s1-label: all cases passed"
    return 0
  else
    IO.println s!"s1-label: {count} failure(s)"
    return 1
