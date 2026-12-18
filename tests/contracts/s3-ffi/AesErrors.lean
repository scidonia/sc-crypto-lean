import ScCrypto

private def patternedBytes (n seed : Nat) : ByteArray := Id.run do
  let mut out := ByteArray.empty
  for i in [0:n] do
    out := out.push (UInt8.ofNat ((i * 37 + seed) % 256))
  return out

private def isKeyErr (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidKeyLength => true
  | _ => false

private def isBlockErr (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidBlockLength => true
  | _ => false

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let validKey16 := patternedBytes 16 11
  let validKey32 := patternedBytes 32 12
  let validBlock := patternedBytes 16 13

  let wrongKeyLengths : List Nat := [0, 15, 17, 31, 33]
  let keyLengthsOk :=
    wrongKeyLengths.all fun n =>
      isKeyErr (ScCrypto.aesEcbEncryptBlock (patternedBytes n 21) validBlock)

  let wrongBlockLengths : List Nat := [0, 15, 17, 32]
  let blockLengthsOk :=
    wrongBlockLengths.all fun n =>
      isBlockErr (ScCrypto.aesEcbEncryptBlock validKey16 (patternedBytes n 31)) &&
        isBlockErr (ScCrypto.aesEcbEncryptBlock validKey32 (patternedBytes n 31))

  let precedenceOk :=
    isKeyErr
        (ScCrypto.aesEcbEncryptBlock (patternedBytes 15 41) (patternedBytes 17 42)) &&
      isKeyErr
        (ScCrypto.aesEcbEncryptBlock (patternedBytes 33 43) ByteArray.empty)

  check "aes-ecb-key-lengths" keyLengthsOk
  check "aes-ecb-block-lengths" blockLengthsOk
  check "aes-ecb-precedence-key-before-block" precedenceOk

  let count ← failures.get
  if count == 0 then
    IO.println "s3-aes-errors: all cases passed"
    return 0
  else
    IO.println s!"s3-aes-errors: {count} failure(s)"
    return 1
