import ScCrypto

private def bytesRange (start count : Nat) : ByteArray := Id.run do
  let mut out : ByteArray := .empty
  for i in [0:count] do
    out := out.push (UInt8.ofNat (start + i))
  return out

private def isOkOfSize (r : Except ScCrypto.CryptoError ByteArray) (n : Nat) : Bool :=
  match r with
  | .ok bytes => bytes.size == n
  | .error _ => false

private def isInvalidLabel (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidLabel => true
  | _ => false

private def isInvalidContext (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidContext => true
  | _ => false

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let secret := bytesRange 0 32
  let label249 := String.ofList (List.replicate 249 'a')
  let label250 := String.ofList (List.replicate 250 'a')
  let labelUtf8_250 := String.ofList (List.replicate 125 'é')
  let labelUtf8_249 := String.ofList (List.replicate 124 'é' ++ ['a'])
  let context255 := bytesRange 0 255
  let context256 := bytesRange 0 256

  check "hkdf-label-249" <|
    isOkOfSize (ScCrypto.hkdfExpandLabel secret label249 ByteArray.empty 16) 16
  check "hkdf-label-250-rejected" <|
    isInvalidLabel (ScCrypto.hkdfExpandLabel secret label250 ByteArray.empty 16)
  check "hkdf-label-utf8-250-rejected" <|
    isInvalidLabel (ScCrypto.hkdfExpandLabel secret labelUtf8_250 ByteArray.empty 16)
  check "hkdf-label-utf8-249" <|
    isOkOfSize (ScCrypto.hkdfExpandLabel secret labelUtf8_249 ByteArray.empty 16) 16
  check "hkdf-context-255" <|
    isOkOfSize (ScCrypto.hkdfExpandLabel secret "test" context255 16) 16
  check "hkdf-context-256-rejected" <|
    isInvalidContext (ScCrypto.hkdfExpandLabel secret "test" context256 16)

  let count ← failures.get
  if count == 0 then
    IO.println "s1-label-context-limit: all cases passed"
    return 0
  else
    IO.println s!"s1-label-context-limit: {count} failure(s)"
    return 1
