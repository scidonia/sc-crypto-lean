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

private def isNonceErr (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidNonceLength => true
  | _ => false

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let validKey := patternedBytes 32 51
  let validNonce := patternedBytes 12 52

  let wrongKeyLengths : List Nat := [0, 15, 16, 31, 33]
  let keyLengthsOk :=
    wrongKeyLengths.all fun n =>
      isKeyErr (ScCrypto.chacha20Block (patternedBytes n 61) validNonce 1)

  let wrongNonceLengths : List Nat := [0, 11, 13, 16]
  let nonceLengthsOk :=
    wrongNonceLengths.all fun n =>
      isNonceErr (ScCrypto.chacha20Block validKey (patternedBytes n 71) 1)

  let precedenceOk :=
    isKeyErr
        (ScCrypto.chacha20Block (patternedBytes 16 81) (patternedBytes 11 82) 1) &&
      isKeyErr
        (ScCrypto.chacha20Block (patternedBytes 33 83) ByteArray.empty 1)

  check "chacha20-block-key-lengths" keyLengthsOk
  check "chacha20-block-nonce-lengths" nonceLengthsOk
  check "chacha20-block-precedence-key-before-nonce" precedenceOk

  let count ← failures.get
  if count == 0 then
    IO.println "s3-chacha-errors: all cases passed"
    return 0
  else
    IO.println s!"s3-chacha-errors: {count} failure(s)"
    return 1
