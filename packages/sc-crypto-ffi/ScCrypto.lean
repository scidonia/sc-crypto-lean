/-
  SHA-256, HMAC-SHA256, HKDF-SHA256, AEAD (AES-128-GCM, AES-256-GCM,
  ChaCha20-Poly1305), header-protection blocks (one AES-ECB block and the RFC 8439
  ChaCha20 block), RSA-SHA256 PKCS#1 v1.5 signing from a PEM private key, OS random
  bytes, lowercase hex, and base64, backed by OpenSSL.

  The SHA-256, HMAC-SHA256, hex, and base64 declarations match `sc-crypto-pure`;
  HKDF-SHA256, AEAD, header-protection blocks, RSA signing, OS random bytes, and
  `CryptoError` exist only in this package. HMAC-SHA256, HKDF-SHA256, hex, and base64
  are Lean; SHA-256, AEAD, the header-protection blocks, RSA signing, and `randomBytes`
  cross the FFI boundary. `randomBytes` is effectful (`IO`). A consumer adds `-lcrypto`
  to the executables that link this library.
-/
namespace ScCrypto

/-- Typed validation and failure outcomes for the crypto primitives. -/
inductive CryptoError where
  | invalidKeyLength
  | invalidNonceLength
  | invalidCiphertextLength
  | invalidBlockLength
  | invalidOutputLength
  | invalidLabel
  | invalidContext
  | authenticationFailed
  | entropyUnavailable
  | invalidPrivateKeyPem
  | unsupportedPrivateKey
  | signingFailed
  deriving Repr, BEq, DecidableEq

/-- Human-readable error text; no key, nonce, or message bytes are included. -/
instance : ToString CryptoError where
  toString
    | .invalidKeyLength => "invalid key length"
    | .invalidNonceLength => "invalid nonce length"
    | .invalidCiphertextLength => "invalid ciphertext length"
    | .invalidBlockLength => "invalid block length"
    | .invalidOutputLength => "invalid output length"
    | .invalidLabel => "invalid label"
    | .invalidContext => "invalid context"
    | .authenticationFailed => "authentication failed"
    | .entropyUnavailable => "entropy unavailable"
    | .invalidPrivateKeyPem => "invalid private key PEM"
    | .unsupportedPrivateKey => "unsupported private key"
    | .signingFailed => "signing failed"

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

/-- RFC 5869 HKDF-Extract with SHA-256: `HMAC-SHA256(salt, ikm)`.
A zero-length salt is treated as 32 zero bytes. -/
def hkdfExtract (salt ikm : ByteArray) : ByteArray :=
  let effectiveSalt :=
    if salt.size == 0 then
      ByteArray.mk (List.replicate 32 (0 : UInt8)).toArray
    else salt
  hmacSha256 effectiveSalt ikm

/-- RFC 5869 HKDF-Expand with SHA-256. A request above 255 blocks (8160 bytes) is
refused with `invalidOutputLength`; a zero-length request returns empty bytes. -/
def hkdfExpand (prk info : ByteArray) (length : Nat) :
    Except CryptoError ByteArray :=
  if length > 8160 then
    .error .invalidOutputLength
  else if length == 0 then
    .ok ByteArray.empty
  else Id.run do
    let blocks := (length + 31) / 32
    let mut t := ByteArray.empty
    let mut out := ByteArray.empty
    for i in [1:blocks + 1] do
      t := hmacSha256 prk (t ++ info ++ ByteArray.mk #[UInt8.ofNat i])
      out := out ++ t
    let mut result := ByteArray.empty
    for i in [0:length] do
      result := result.push out[i]!
    return .ok result

/-- Big-endian two-byte encoding of the low 16 bits of `n`. -/
private def u16Bytes (n : Nat) : ByteArray :=
  ByteArray.mk #[UInt8.ofNat (n / 256), UInt8.ofNat (n % 256)]

/-- RFC 8446 §7.1 `HKDF-Expand-Label` with SHA-256, prepending `"tls13 "` to `label`.
Validation runs in argument order: `label` UTF-8 above 249 bytes is `invalidLabel`,
`context` above 255 bytes is `invalidContext`, and output length above 8160 bytes is
`invalidOutputLength`. -/
def hkdfExpandLabel (secret : ByteArray) (label : String) (context : ByteArray)
    (length : Nat) : Except CryptoError ByteArray :=
  let labelBytes := label.toUTF8
  if labelBytes.size > 249 then
    .error .invalidLabel
  else if context.size > 255 then
    .error .invalidContext
  else if length > 8160 then
    .error .invalidOutputLength
  else
    let fullLabel := "tls13 ".toUTF8 ++ labelBytes
    let hkdfLabel :=
      u16Bytes length
        ++ ByteArray.mk #[UInt8.ofNat fullLabel.size]
        ++ fullLabel
        ++ ByteArray.mk #[UInt8.ofNat context.size]
        ++ context
    hkdfExpand secret hkdfLabel length

/-- Authenticated encryption algorithms supported by `sc-crypto-ffi`. There is no
unauthenticated mode. -/
inductive AeadAlgorithm where
  | aes128Gcm
  | aes256Gcm
  | chacha20Poly1305
  deriving Repr, BEq, DecidableEq

/-- Required key length in bytes for each AEAD algorithm. -/
private def AeadAlgorithm.keyLength : AeadAlgorithm -> Nat
  | .aes128Gcm => 16
  | .aes256Gcm => 32
  | .chacha20Poly1305 => 32

/-- Bridge code for each AEAD algorithm. -/
private def AeadAlgorithm.code : AeadAlgorithm -> UInt8
  | .aes128Gcm => 0
  | .aes256Gcm => 1
  | .chacha20Poly1305 => 2

/-- Largest length OpenSSL's `int`-typed EVP update calls accept without truncation. -/
private def maxOpenSslLength : Nat := 2147483647

/-- OpenSSL EVP seal bridge: returns ciphertext ++ 16-byte tag. -/
@[extern "sc_crypto_aead_seal"]
private opaque aeadSealRaw (code : UInt8) (key nonce aad plaintext : @& ByteArray) :
    ByteArray

/-- OpenSSL EVP open bridge: `some plaintext` only when the tag verifies. -/
@[extern "sc_crypto_aead_open"]
private opaque aeadOpenRaw (code : UInt8) (key nonce aad ciphertext : @& ByteArray) :
    Option ByteArray

/-- Authenticated encryption with a 12-byte nonce and a 16-byte tag (RFC 5116 /
RFC 8439). Returns the ciphertext followed by the 16-byte tag. Key and nonce lengths are
validated up front; there is no unauthenticated mode. -/
def aeadSeal (alg : AeadAlgorithm) (key nonce aad plaintext : ByteArray) :
    Except CryptoError ByteArray :=
  if key.size != alg.keyLength then
    .error .invalidKeyLength
  else if nonce.size != 12 then
    .error .invalidNonceLength
  else if aad.size > maxOpenSslLength || plaintext.size > maxOpenSslLength then
    .error .invalidOutputLength
  else
    .ok (aeadSealRaw alg.code key nonce aad plaintext)

/-- Authenticated decryption with a 12-byte nonce and a 16-byte tag. Returns the
plaintext only after the tag verifies; a bad tag or tampered ciphertext or associated data
is `authenticationFailed`, and a ciphertext shorter than the 16-byte tag is
`invalidCiphertextLength`. Key and nonce lengths are validated up front. -/
def aeadOpen (alg : AeadAlgorithm) (key nonce aad ciphertext : ByteArray) :
    Except CryptoError ByteArray :=
  if key.size != alg.keyLength then
    .error .invalidKeyLength
  else if nonce.size != 12 then
    .error .invalidNonceLength
  else if ciphertext.size < 16 then
    .error .invalidCiphertextLength
  else if aad.size > maxOpenSslLength || ciphertext.size > maxOpenSslLength then
    .error .invalidCiphertextLength
  else
    match aeadOpenRaw alg.code key nonce aad ciphertext with
    | some plaintext => .ok plaintext
    | none => .error .authenticationFailed

/-- OpenSSL bridge for one AES-ECB block: returns 16 encrypted bytes. -/
@[extern "sc_crypto_aes_ecb_encrypt_block"]
private opaque aesEcbEncryptBlockRaw (key block : @& ByteArray) : ByteArray

/-- OpenSSL bridge for the 64-byte RFC 8439 section 2.3 ChaCha20 block. -/
@[extern "sc_crypto_chacha20_block"]
private opaque chacha20BlockRaw (key nonce : @& ByteArray) (counter : UInt32) :
    ByteArray

/-- Encrypt one 16-byte block with AES-ECB: AES-128 for a 16-byte key and AES-256 for
a 32-byte key, with padding disabled. Any other key length is `invalidKeyLength`; any
block length other than 16 is `invalidBlockLength`. Returns exactly 16 bytes. This is a
low-level header-protection primitive: QUIC sample offsets and header-mask logic stay
in the consumer. -/
def aesEcbEncryptBlock (key block : ByteArray) : Except CryptoError ByteArray :=
  if key.size != 16 && key.size != 32 then
    .error .invalidKeyLength
  else if block.size != 16 then
    .error .invalidBlockLength
  else
    .ok (aesEcbEncryptBlockRaw key block)

/-- The 64-byte RFC 8439 section 2.3 ChaCha20 block function output for a 32-byte key,
12-byte nonce, and caller-supplied 32-bit block counter. Any key length other than 32
is `invalidKeyLength`; any nonce length other than 12 is `invalidNonceLength`. This is
a low-level header-protection primitive: QUIC sample offsets and header-mask logic stay
in the consumer. -/
def chacha20Block (key nonce : ByteArray) (counter : UInt32) :
    Except CryptoError ByteArray :=
  if key.size != 32 then
    .error .invalidKeyLength
  else if nonce.size != 12 then
    .error .invalidNonceLength
  else
    .ok (chacha20BlockRaw key nonce counter)

/-- OpenSSL `RAND_bytes` bridge: `some bytes` on success, `none` when OpenSSL reports
entropy failure. -/
@[extern "sc_crypto_random_bytes"]
private opaque randomBytesRaw (length : UInt32) : IO (Option ByteArray)

/-- Draw `length` OS-backed random bytes from OpenSSL `RAND_bytes`. A zero-length request
returns empty bytes without touching the entropy source. A request above 2^31 - 1
(`INT_MAX`) is refused up front with `invalidOutputLength` rather than truncated, and any
`RAND_bytes` failure or non-success return maps to `entropyUnavailable`; there is no
deterministic or `/dev/urandom` fallback. -/
def randomBytes (length : Nat) : IO (Except CryptoError ByteArray) := do
  if length == 0 then
    return .ok ByteArray.empty
  else if length > maxOpenSslLength then
    return .error .invalidOutputLength
  else
    match ← randomBytesRaw (UInt32.ofNat length) with
    | some bytes => return .ok bytes
    | none => return .error .entropyUnavailable

/-- Raw OpenSSL bridge outcome for RSA-SHA256 PKCS#1 v1.5 signing. -/
private inductive RsaSignResult where
  | ok (signature : ByteArray)
  | invalidPem
  | unsupportedKey
  | signFailed
  deriving Inhabited

/-- OpenSSL PEM-private-key RSASSA-PKCS1-v1_5 SHA-256 signing bridge. -/
@[extern "sc_crypto_rsa_sign_pkcs1v15_sha256"]
private opaque rsaSignPkcs1v15Sha256Raw
    (privateKeyPemBytes message : @& ByteArray) : RsaSignResult

/-- RSASSA-PKCS1-v1_5 signing with SHA-256 (RFC 8017, RFC 7518 section 3.3) over a
PEM private key, returning the raw signature bytes. The key is parsed in-process by
OpenSSL EVP with no password prompt, temporary file, or subprocess; an encrypted key is
refused because no passphrase is accepted. A PEM that does not parse is
`invalidPrivateKeyPem`, a parsed key that is not an unrestricted RSA key (for example EC
or RSA-PSS) is `unsupportedPrivateKey`, and an OpenSSL signing failure is
`signingFailed`. The message is arbitrary bytes, including empty input. -/
def rsaSignPkcs1v15Sha256 (privateKeyPem : String) (message : ByteArray) :
    Except CryptoError ByteArray :=
  match rsaSignPkcs1v15Sha256Raw privateKeyPem.toUTF8 message with
  | .ok signature => .ok signature
  | .invalidPem => .error .invalidPrivateKeyPem
  | .unsupportedKey => .error .unsupportedPrivateKey
  | .signFailed => .error .signingFailed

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
