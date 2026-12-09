/-
  SHA-256, HMAC-SHA256, lowercase hex, and base64, with SHA-256 from OpenSSL.

  This package has the same public module and surface as `sc-crypto-pure`. HMAC-SHA256, hex,
  and base64 are Lean in both; only SHA-256 crosses the FFI boundary. A consumer switches
  packages without changing an import, and adds `-lcrypto` to the executables that link this
  library.
-/
namespace ScCrypto

/-- SHA-256 over a byte string, as a 32-byte big-endian digest, from OpenSSL. -/
@[extern "sc_crypto_sha256"]
opaque sha256 (input : @& ByteArray) : ByteArray

/-- Apply one pad byte to every byte of `key`. -/
private def xorPad (key : ByteArray) (pad : UInt8) : ByteArray := Id.run do
  let mut out := ByteArray.empty
  for i in [0:key.size] do
    out := out.push (key[i]! ^^^ pad)
  return out

/-- HMAC-SHA256 (RFC 2104) with the 64-byte SHA-256 block size. -/
def hmacSha256 (key msg : ByteArray) : ByteArray := Id.run do
  let normalized := if key.size > 64 then sha256 key else key
  let mut padded := normalized
  while padded.size < 64 do
    padded := padded.push 0
  let inner := sha256 (xorPad padded 0x36 ++ msg)
  return sha256 (xorPad padded 0x5c ++ inner)

/-- One lowercase hexadecimal digit. -/
private def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

/-- Lowercase hexadecimal text. -/
def hexLower (bytes : ByteArray) : String := Id.run do
  let mut out : Array Char := #[]
  for i in [0:bytes.size] do
    let b := bytes[i]!.toNat
    out := out.push (hexDigit (b / 16))
    out := out.push (hexDigit (b % 16))
  return String.ofList out.toList

/-- SHA-256 as lowercase hexadecimal text. -/
def sha256Hex (input : ByteArray) : String :=
  hexLower (sha256 input)

/-- RFC 4648 base64. -/
def base64 (bytes : ByteArray) : String := Id.run do
  let alphabet :=
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toList
  let mut out : Array Char := #[]
  let mut i := 0
  while i < bytes.size do
    let b0 := bytes[i]!.toNat
    let b1 := if i + 1 < bytes.size then bytes[i + 1]!.toNat else 0
    let b2 := if i + 2 < bytes.size then bytes[i + 2]!.toNat else 0
    out := out.push (alphabet.getD (b0 / 4) 'A')
    out := out.push (alphabet.getD ((b0 % 4) * 16 + b1 / 16) 'A')
    if i + 1 < bytes.size then
      out := out.push (alphabet.getD ((b1 % 16) * 4 + b2 / 64) 'A')
    else
      out := out.push '='
    if i + 2 < bytes.size then
      out := out.push (alphabet.getD (b2 % 64) 'A')
    else
      out := out.push '='
    i := i + 3
  return String.ofList out.toList

end ScCrypto
