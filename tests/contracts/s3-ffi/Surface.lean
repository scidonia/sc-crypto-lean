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

private def aesEcbSignature :
    ByteArray → ByteArray → Except ScCrypto.CryptoError ByteArray :=
  ScCrypto.aesEcbEncryptBlock

private def chacha20BlockSignature :
    ByteArray → ByteArray → UInt32 → Except ScCrypto.CryptoError ByteArray :=
  ScCrypto.chacha20Block

private def okSize (r : Except ScCrypto.CryptoError ByteArray) (n : Nat) : Bool :=
  match r with
  | .ok bytes => bytes.size == n
  | .error _ => false

def main : IO UInt32 := do
  let aesKey := bytesOfHex "000102030405060708090a0b0c0d0e0f"
  let block := bytesOfHex "00112233445566778899aabbccddeeff"
  let chachaKey :=
    bytesOfHex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  let nonce := bytesOfHex "000000090000004a00000000"
  let aesOk := okSize (aesEcbSignature aesKey block) 16
  let chachaOk := okSize (chacha20BlockSignature chachaKey nonce 1) 64
  if aesOk && chachaOk then
    IO.println "PASS header-protection-surface"
    return 0
  else
    IO.println "FAIL header-protection-surface"
    return 1
