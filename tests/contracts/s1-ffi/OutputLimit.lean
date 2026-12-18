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

private def isOkOfSize (r : Except ScCrypto.CryptoError ByteArray) (n : Nat) : Bool :=
  match r with
  | .ok bytes => bytes.size == n
  | .error _ => false

private def isOkOfSizeWithDigest (r : Except ScCrypto.CryptoError ByteArray)
    (n : Nat) (digest : String) : Bool :=
  match r with
  | .ok bytes => bytes.size == n && ScCrypto.sha256Hex bytes == digest
  | .error _ => false

private def isInvalidOutputLength (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidOutputLength => true
  | _ => false

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let prk := bytesOfHex "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
  let info := bytesOfHex "f0f1f2f3f4f5f6f7f8f9"

  check "hkdf-expand-zero" <|
    isOkOfSize (ScCrypto.hkdfExpand prk info 0) 0
  check "hkdf-expand-max-8160" <|
    isOkOfSizeWithDigest (ScCrypto.hkdfExpand prk info 8160) 8160
      "06ce7419405a88a66ba5c9795579cb05130c85101924d187552a0f7f57deb091"
  check "hkdf-expand-reject-8161" <|
    isInvalidOutputLength (ScCrypto.hkdfExpand prk info 8161)
  check "hkdf-expand-label-max-8160" <|
    isOkOfSize (ScCrypto.hkdfExpandLabel prk "quic key" ByteArray.empty 8160) 8160
  check "hkdf-expand-label-reject-8161" <|
    isInvalidOutputLength (ScCrypto.hkdfExpandLabel prk "quic key" ByteArray.empty 8161)

  let count ← failures.get
  if count == 0 then
    IO.println "s1-output-limit: all cases passed"
    return 0
  else
    IO.println s!"s1-output-limit: {count} failure(s)"
    return 1
