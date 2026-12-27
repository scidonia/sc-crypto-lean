import ScCrypto

/-!
The ffi-only vector check for the QUIC packet-protection primitives. It pins the
published RFC 5869, RFC 8439, and NIST AES-GCM vectors, the RFC 9001 Appendix A
initial-secret and protected-packet values at the primitive boundary (the fixture
builds the QUIC header, nonce, and header mask itself), and the typed error cases.
-/

private def hexNibble (c : Char) : Nat :=
  let n := c.toNat
  if n >= 48 && n <= 57 then n - 48
  else if n >= 97 && n <= 102 then n - 97 + 10
  else if n >= 65 && n <= 70 then n - 65 + 10
  else 0

private def bytesOfHex (s : String) : ByteArray := Id.run do
  let chars := s.toList.toArray
  let mut out : ByteArray := .empty
  let mut i := 0
  while i + 1 < chars.size do
    let hi := hexNibble chars[i]!
    let lo := hexNibble chars[i + 1]!
    out := out.push (UInt8.ofNat (hi * 16 + lo))
    i := i + 2
  return out

private def bytesRange (start count : Nat) : ByteArray := Id.run do
  let mut out : ByteArray := .empty
  for i in [0:count] do
    out := out.push (UInt8.ofNat (start + i))
  return out

private def repeatByte (count : Nat) (value : UInt8) : ByteArray := Id.run do
  let mut out : ByteArray := .empty
  for _ in [0:count] do
    out := out.push value
  return out

private def padTo (bytes : ByteArray) (length : Nat) : ByteArray :=
  if bytes.size >= length then bytes else bytes ++ repeatByte (length - bytes.size) 0

private def sliceBytes (bytes : ByteArray) (start length : Nat) : ByteArray := Id.run do
  let mut out : ByteArray := .empty
  for i in [start:start + length] do
    if i < bytes.size then
      out := out.push bytes[i]!
  return out

private def xorBytes (a b : ByteArray) : ByteArray := Id.run do
  let mut out : ByteArray := .empty
  for i in [0:a.size] do
    let bv := if i < b.size then b[i]! else 0
    out := out.push (a[i]! ^^^ bv)
  return out

private def xorAt (bytes : ByteArray) (index : Nat) (value : UInt8) : ByteArray := Id.run do
  let mut out : ByteArray := .empty
  for i in [0:bytes.size] do
    let byte := if i == index then bytes[i]! ^^^ value else bytes[i]!
    out := out.push byte
  return out

private def flipByte (bytes : ByteArray) (index : Nat) : ByteArray :=
  xorAt bytes index (UInt8.ofNat 255)

private def pnBytes12 (pn : UInt32) : ByteArray := Id.run do
  let value := pn.toNat
  let mut out : ByteArray := .empty
  for _ in [0:8] do
    out := out.push 0
  out := out.push (UInt8.ofNat (value / 16777216 % 256))
  out := out.push (UInt8.ofNat (value / 65536 % 256))
  out := out.push (UInt8.ofNat (value / 256 % 256))
  out := out.push (UInt8.ofNat (value % 256))
  return out

private def applyHeaderMask (header mask : ByteArray) (pnOffset pnLength : Nat) :
    ByteArray := Id.run do
  let mut out := header
  out := xorAt out 0 (UInt8.ofNat (mask[0]!.toNat % 16))
  for i in [0:pnLength] do
    out := xorAt out (pnOffset + i) mask[1 + i]!
  return out

private def bytesHexEq (bytes : ByteArray) (expectedHex : String) : Bool :=
  bytes.size == expectedHex.length / 2 && ScCrypto.hexLower bytes == expectedHex

private def hexEq (result : Except ScCrypto.CryptoError ByteArray)
    (expectedHex : String) : Bool :=
  match result with
  | .ok bytes => bytesHexEq bytes expectedHex
  | .error _ => false

private def isError (result : Except ScCrypto.CryptoError ByteArray)
    (expected : ScCrypto.CryptoError) : Bool :=
  match result with
  | .error err => err == expected
  | .ok _ => false

private def orEmpty (result : Except ScCrypto.CryptoError ByteArray) : ByteArray :=
  match result with
  | .ok bytes => bytes
  | .error _ => ByteArray.empty

private def vectorOk (alg : ScCrypto.AeadAlgorithm)
    (keyHex nonceHex aadHex plaintextHex sealedHex : String) : Bool :=
  let key := bytesOfHex keyHex
  let nonce := bytesOfHex nonceHex
  let aad := bytesOfHex aadHex
  let plaintext := bytesOfHex plaintextHex
  let sealedResult := ScCrypto.aeadSeal alg key nonce aad plaintext
  let sealOk := hexEq sealedResult sealedHex
  let openOk :=
    match sealedResult with
    | .ok sealed =>
      match ScCrypto.aeadOpen alg key nonce aad sealed with
      | .ok recovered => recovered == plaintext
      | .error _ => false
    | .error _ => false
  sealOk && openOk

private def aeadSealError (alg : ScCrypto.AeadAlgorithm)
    (key nonce aad plaintext : ByteArray) (expected : ScCrypto.CryptoError) : Bool :=
  isError (ScCrypto.aeadSeal alg key nonce aad plaintext) expected

private def aeadOpenError (alg : ScCrypto.AeadAlgorithm)
    (key nonce aad ciphertext : ByteArray) (expected : ScCrypto.CryptoError) : Bool :=
  isError (ScCrypto.aeadOpen alg key nonce aad ciphertext) expected

private def aeadErrorCases (name : String) (alg : ScCrypto.AeadAlgorithm)
    (key nonce aad plaintext : ByteArray) : List (String × Bool) :=
  let sealedResult := ScCrypto.aeadSeal alg key nonce aad plaintext
  let sealed := orEmpty sealedResult
  let baseline :=
    match sealedResult with
    | .ok bytes => bytes.size == plaintext.size + 16
    | .error _ => false
  let wrongKey := key ++ repeatByte 1 0
  let wrongNonce := nonce ++ repeatByte 1 0
  let shortCiphertext := sliceBytes sealed 0 15
  [
    (name ++ "-seal-baseline", baseline),
    (name ++ "-seal-key-length",
      aeadSealError alg wrongKey nonce aad plaintext .invalidKeyLength),
    (name ++ "-seal-nonce-length",
      aeadSealError alg key wrongNonce aad plaintext .invalidNonceLength),
    (name ++ "-open-key-length",
      aeadOpenError alg wrongKey nonce aad sealed .invalidKeyLength),
    (name ++ "-open-nonce-length",
      aeadOpenError alg key wrongNonce aad sealed .invalidNonceLength),
    (name ++ "-open-short-ciphertext-empty",
      aeadOpenError alg key nonce aad ByteArray.empty .invalidCiphertextLength),
    (name ++ "-open-short-ciphertext-15",
      aeadOpenError alg key nonce aad shortCiphertext .invalidCiphertextLength),
    (name ++ "-bad-tag",
      aeadOpenError alg key nonce aad (flipByte sealed (sealed.size - 1))
        .authenticationFailed),
    (name ++ "-tampered-ciphertext",
      aeadOpenError alg key nonce aad (flipByte sealed 0) .authenticationFailed),
    (name ++ "-tampered-aad",
      aeadOpenError alg key nonce (aad ++ repeatByte 1 0) sealed .authenticationFailed),
    (name ++ "-precedence-key",
      aeadSealError alg wrongKey wrongNonce aad plaintext .invalidKeyLength),
    (name ++ "-precedence-nonce",
      aeadOpenError alg key wrongNonce aad ByteArray.empty .invalidNonceLength)
  ]

private def a2PayloadHex : String := String.join [
  "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
  "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578",
  "616d706c652e636f6dff01000100000a00080006001d00170018001000070005",
  "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba",
  "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400",
  "0d0010000e0403050306030203080408050806002d00020101001c0002400100",
  "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000",
  "75300901100f088394c8f03e51570806048000ffff",
]

private def a2PacketHex : String := String.join [
  "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
  "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
  "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
  "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
  "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
  "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
  "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
  "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
  "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
  "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
  "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
  "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
  "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
  "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
  "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
  "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
  "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
  "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
  "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
  "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
  "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
  "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
  "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
  "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
  "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
  "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
  "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
  "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
  "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
  "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
  "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
  "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
  "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
  "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
  "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
  "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
  "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
  "e221af44860018ab0856972e194cd934",
]

private def a3PayloadHex : String := String.join [
  "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
  "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
  "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
  "020304",
]

private def a3PacketHex : String := String.join [
  "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
  "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
  "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
  "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
  "2158407dd074ee",
]

private def rsaTestKeyPem : String := String.join [
  "-----BEGIN PRIVATE KEY-----\n",
  "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCvA8P5+54RJemL\n",
  "KOuuViSZxQ6Z8q1ssUwCIEWUQ1ZqPNcDrYT5iiLOxKHtwpmz22O+NozAq8LpGZHt\n",
  "w467+TiGS2CJSY3u5O5VCkslhGl/wLt2zeE9ygz+xJ/D1/rbVkSbjem3i9fBASkn\n",
  "Rigcuk8xlseAqQPYGoUPTG7sMAzMOV+9Msc/WT50gcSS2shsaBv8N7+6axUiCqyE\n",
  "VGOdOBXGmUXQZOVdJktb0xRvOi8ZFuMs73NouhRVPMrQoo7UPQmSDrvEEI4Znub8\n",
  "m74MA/7vbxDWghermX8rRTzB/4lJvooow0fryr/XGULNUYPNTCuzsxc1RWPoPz0y\n",
  "TRv992AtAgMBAAECggEANfi4zpYobExfRcGEUNqS5fLNqm8ayUqx0HQIUQ0lEJUb\n",
  "j7BKsjPFwTMFZs+c28jb7RRgeqhdbsoqZQLqORDFvDBxoFTVFud1kjce7n5zlGio\n",
  "xx39iLMPJ+AWDuzDmTF07e2pNifDjOshOFHb2+QeuQGxG33DyDiBcTLWgDLfN3k0\n",
  "qtFaoI2u+fFsEi6QG0rxp2yAphWtQkTC3PaojcLVPVJkxWupR666isXu/XMMSjXO\n",
  "0JA/W09bPgVOSssT5DD/I7qiXHDfxUW/DeDlw2nWYAqCLIs1Hwg//7XfMGDuKAh1\n",
  "oJsAQNhjLH2EWAX2gS12FivhSgK1ZuPeTpxCYtOTJwKBgQDs2uvacCv6CF5DOJeh\n",
  "eZTPgX5qFka1PpUhspqSJjXeUp0dNpWqjofJ22EaXEisHs+zMFMK1qy8xidwpL0B\n",
  "prZZh4ezlbaypjEz29E9MLvpv7/Onhv3OPfSXzKzv+NNN1FkNrdwFu+NXVERX1U7\n",
  "TUSROnjdCeqxM04HCkr/Cu6x0wKBgQC9KTkOQ17mu1AmGblPRLcAhnoGiWEtN1TS\n",
  "krpTHaCtQ5CeBfidlXkrAD1cyXUIeZIXcLtkZwbrWvc6FePVMnrvZAOdLaUgVjgL\n",
  "vH2SCPTTy8pP3jUSq3MXxi19vPE+VVyqteP7mqhKHp+xhvxSIz8mWZyg/Hf1j3Bo\n",
  "av7DRkRl/wKBgQCq1zF9qqEdxQFwzRYZ459hmQ68qHqx6oUY/EGfny4FwWMQGjoT\n",
  "/qCVCcbdg6jrdYHsxrNvQu7vbqIuDrVBxqUKqMZJ03gnHdapiClBULCJ5sQL3WFg\n",
  "jde7Bu2EV6k1Hex4MztW/0QknCWIOVI55v7JHfrlvGxrCg2C6Hq1wYXv/wKBgHmD\n",
  "pbdX5/rokVAobjZRug2IVZMlZVuak87BmxgRjEpBgQFCbLcuciwBd2nHsHrFPef4\n",
  "7yhMVtGSGgciUL2ANCDcasXpsI3ZVR+U8kWBo2T7IPe1kvpvUPwQvuBrI74bL/Ap\n",
  "8E6Mx1b13Tg5spVBNyv3nPp9tMH2Zwts0EO5O+8ZAoGBALvReRBT+KNKXGgnWSlI\n",
  "MPaxWfDvsDvxIZdPzbDpGrMaKsyUVuQsKXRPqC+rIhwBFpamnxL3vvilaZf9PvXM\n",
  "FspR0+1k9gAJl92e7CiExfbH9JBTok+X9bg3gtmmu6sPyLnG7jlVrMkKoCepoRnl\n",
  "JgwbU3H1UOyHCQPTn8SaLbzz\n",
  "-----END PRIVATE KEY-----\n",
]

private def rsaEcKeyPem : String := String.join [
  "-----BEGIN PRIVATE KEY-----\n",
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqoBt08GRaNWCnTGc\n",
  "AYhHk/LP+2ptTg8M/KWl3MOd2CehRANCAARl8dGUM43r6UMV4k5BFqdLePDP6k64\n",
  "2mfDBeGrYt7+r0Ivv6iQasfILNRH8dVyh2tc3nx31y9rCaxhy7XnNePb\n",
  "-----END PRIVATE KEY-----\n",
]

private def rsaPssKeyPem : String := String.join [
  "-----BEGIN PRIVATE KEY-----\n",
  "MIIEvQIBADALBgkqhkiG9w0BAQoEggSpMIIEpQIBAAKCAQEAtaBgbfOXQlMXgAzv\n",
  "mSihm9wta6/dEjqQwOqql0H0e8TTi96030aacphpQBw7CxkOsxfisyAL7RLK+0d8\n",
  "yZx6T0RySU0fQ8pe0jRNB1Bem7JW27dlhG8KlY7D7+p/pKgN+C64/rpTFm79NdzE\n",
  "iu8AenLOkZt3OLee7s4fyi3miP/N2jqyR9eeAGqWejI3rjYPj8pof3qpVtM5rnI1\n",
  "zyCtnk22R/U6d28Ep/cCQ1SD8rfXw5ELV0vqAoZjfpwNPvTV6nfCA6oLhu8KztoR\n",
  "QvyemAvm6bse3sV70fyE+YfJlDjyJfFAzxDKXgDixXjL/DBtLOF38INGJeF6zGiz\n",
  "sVx/1wIDAQABAoIBAAb2LrwIKjQQm0X9OPHV7NvchKEsDH02YXYDiKZjkMttr+4c\n",
  "izJDsofR77bVXi3+t+GFeNsEz3A22DDpfI79wHJpXTgSDLC8gQXtm0Y8fmPZYhrp\n",
  "3KpG11EEN95qTpoxFtf8cnrRCX5CotH9tEre/lWzMNfD7b3uy9i7bdyCBeQaWVbT\n",
  "7yKegxUvPwKnE+YUGjj9HjkxI8JqgdO8PDf4gFBIHV1Hvrg5HJK+Q5oVKPswk+jJ\n",
  "a20Fpc/B3+SDSajgqLE8lWYtGjtk5XVIXsQjUiPf7owxy6vMzfFUN7WhcfeHaHj+\n",
  "VtlKde1HUnCFEvLqU1SHLX7zoJfvGDMr7XDqYQECgYEA8Wg6H35axI6BMc+8HQsP\n",
  "OizLpdEnGPDKIzbj+cM7A9QjJV2J6hk1U1ps8SqeOvyfapJlyEBitlRvdpZQTDiX\n",
  "Ilyvo+nzZtnuG03T3Ggex6HeZ0PDvoy7WKPVcxa2UuBI4PEa32JuQbdJtSkH+kj0\n",
  "B373+EsMLYXPxwlGMXVUhpkCgYEAwJsLYTO2+AyULQhqBbrLfaHW5EeqS41Yja2P\n",
  "3qzXxj61Z5oAGo/5nIcisawzhuMvWKu79CpeUHrCK9lL8LPJKMMNjlQoveYpnPAf\n",
  "4g0znsnw66kxRnnwr5mM3/cVLGmbRvlxTRRzU68mFfvg+aZ4F4dWim+KtZzW/Og3\n",
  "pMxa7+8CgYEAly/DVv33Mqpc1ylWkonem3x6ffqjFceXkL5LwJw4VYmCCWCvguEO\n",
  "uIklOVSLjD2ySTgubl+EctQmiopQ96tpW6fYiDt4qK1LpeX0DVFYFYaWlu2lpazV\n",
  "mAnjIBTVUsoMWnQldElc6+MyUjbEPEd8LUWjXukBU3E+U1THlSn6KeECgYEAuwfU\n",
  "DRfC3SyZ1wEMs3Oolt7JZfORkrw2+Z1Iz9rXzVKnpWsOHr0gjrdLIW0uvBVwrJJX\n",
  "ecqKu2v5kcr4y0xKUqLWTxe6WG1gi11CGKjpL5C5up4Zk25mIp7hBbtRfEcw2cLw\n",
  "GwF43BKA0Wg+Fy9n/rEVgGjAMYuT2RNGtWkcBVECgYEAkyxbRjHwg9AcMmguE5XL\n",
  "KkQU63FTlNKhKmf8EBc3UFRVTcrN8ApBn2IOlDh3/iwSzd/wm4gK1SiLFT1/gu7T\n",
  "q5o5+GSuQb8DyOJM81MUolaIKtBh7kGx7WL4R4t51iJJtNoB/tXsxg2+2SrT2nER\n",
  "2IHltpr6hU7uTZnccmj0fNA=\n",
  "-----END PRIVATE KEY-----\n",
]

private def rsaEncryptedKeyPem : String := String.join [
  "-----BEGIN ENCRYPTED PRIVATE KEY-----\n",
  "MIIBhTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQRUgN1+9yA9keHbcP\n",
  "YQlEWQICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEAQIEEDS7VsHceBCTHw7Q\n",
  "c8tFb8kEggEgC6g05L5KWkUsFrypyoD1wgL6HLzhry06TIdhAOXM+kmNXPKNYAdl\n",
  "Jlf+LlKEQ48ftiWjxk1MfSLHYq/lKZoukpFGB6Eao2dlSpuFigN5mfSYtnVcb2mV\n",
  "F3AKkmREw2zPfcrTGJSSFKK/19h3RPS9tdyfeBI7FLyrvOZ3qzX5TtU1LSOv1Ipm\n",
  "GDZ+S7/pQJtzEwuhH8lw4mhNiqaLdy+r2vZ96fvZ+JlWHcX9KKaHPGBHJer0omdB\n",
  "QH1qesMlgIKbxDTF7331ZTBif8PUECLhAqFLcdzrYzxsz9shlZ4wf37eLZM0+E+j\n",
  "F9vABfivIotCv3SStZ4HlxHIpOy6f5CjU/IJnk8Oc/4buNJXo0wTbDdngHTQophC\n",
  "uOOov1zWq0JQ\n",
  "-----END ENCRYPTED PRIVATE KEY-----\n",
]

private def rsaSmallKeyPem : String := String.join [
  "-----BEGIN RSA PRIVATE KEY-----\n",
  "MIH9AgEAAjMAwCRWZ8merLpAhEs65n4bVHedjJgtHF5dDQ2rtgA+C7XgpNUbIhKf\n",
  "pDFvoq3bdFybm1sCAwEAAQIzAL8KIiMVcz/X+9fNmOWdkvzb5XjpwUiIhkh795ef\n",
  "kPWGEehQA/L+4JC0gCBbuhtIP+g5AhoAwP/uEjRWeJCrze8SNFZ4kKvN7xI0VniQ\n",
  "hQIaAP7cugmHZUMhD+3LoJh2VDIf7cugmHZUMl8CGgCBnR9YcHfGHnqTIcRbC9uK\n",
  "ZSc3MEWf8PY1AhlKN+MhVUGC7ATkffEVlRftxOiN7QWZJ+nHAhoAshnUlMrzrxuw\n",
  "QTGIyMb5aw8ybq6Kgk35VA==\n",
  "-----END RSA PRIVATE KEY-----\n",
]

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  -- RFC 5869 HKDF-SHA256 test cases 1, 2, and 3.
  let ikm1 := bytesOfHex (String.join (List.replicate 22 "0b"))
  let salt1 := bytesOfHex "000102030405060708090a0b0c"
  let info1 := bytesOfHex "f0f1f2f3f4f5f6f7f8f9"
  let prk1 := ScCrypto.hkdfExtract salt1 ikm1
  check "hkdf-extract-rfc5869-case1" <|
    bytesHexEq prk1 "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
  check "hkdf-expand-rfc5869-case1" <|
    hexEq (ScCrypto.hkdfExpand prk1 info1 42)
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

  let ikm2 := bytesRange 0 80
  let salt2 := bytesRange 96 80
  let info2 := bytesRange 176 80
  let prk2 := ScCrypto.hkdfExtract salt2 ikm2
  check "hkdf-extract-rfc5869-case2" <|
    bytesHexEq prk2 "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
  check "hkdf-expand-rfc5869-case2" <|
    hexEq (ScCrypto.hkdfExpand prk2 info2 82)
      ("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c" ++
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71" ++
        "cc30c58179ec3e87c14c01d5c1f3434f1d87")

  let prk3 := ScCrypto.hkdfExtract ByteArray.empty ikm1
  check "hkdf-extract-rfc5869-case3" <|
    bytesHexEq prk3 "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
  check "hkdf-expand-rfc5869-case3" <|
    hexEq (ScCrypto.hkdfExpand prk3 ByteArray.empty 42)
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"

  -- HKDF limits and typed errors.
  check "hkdf-expand-zero" <|
    hexEq (ScCrypto.hkdfExpand prk1 ByteArray.empty 0) ""
  check "hkdf-expand-max-8160" <|
    match ScCrypto.hkdfExpand prk1 ByteArray.empty 8160 with
    | .ok bytes => bytes.size == 8160
    | .error _ => false
  check "hkdf-expand-reject-8161" <|
    isError (ScCrypto.hkdfExpand prk1 ByteArray.empty 8161) .invalidOutputLength
  check "hkdf-expand-label-zero" <|
    hexEq (ScCrypto.hkdfExpandLabel prk1 "quic key" ByteArray.empty 0) ""
  check "hkdf-expand-label-max-8160" <|
    match ScCrypto.hkdfExpandLabel prk1 "quic key" ByteArray.empty 8160 with
    | .ok bytes => bytes.size == 8160
    | .error _ => false
  check "hkdf-expand-label-reject-8161" <|
    isError (ScCrypto.hkdfExpandLabel prk1 "quic key" ByteArray.empty 8161)
      .invalidOutputLength
  let label249 := String.ofList (List.replicate 249 'a')
  let label250 := String.ofList (List.replicate 250 'a')
  check "hkdf-expand-label-249" <|
    match ScCrypto.hkdfExpandLabel prk1 label249 ByteArray.empty 16 with
    | .ok bytes => bytes.size == 16
    | .error _ => false
  check "hkdf-expand-label-250-rejected" <|
    isError (ScCrypto.hkdfExpandLabel prk1 label250 ByteArray.empty 16) .invalidLabel
  let context255 := repeatByte 255 0
  let context256 := repeatByte 256 0
  check "hkdf-expand-label-context-255" <|
    match ScCrypto.hkdfExpandLabel prk1 "quic key" context255 16 with
    | .ok bytes => bytes.size == 16
    | .error _ => false
  check "hkdf-expand-label-context-256-rejected" <|
    isError (ScCrypto.hkdfExpandLabel prk1 "quic key" context256 16) .invalidContext
  check "hkdf-expand-label-precedence-label" <|
    isError (ScCrypto.hkdfExpandLabel prk1 label250 context256 8161) .invalidLabel
  check "hkdf-expand-label-precedence-context" <|
    isError (ScCrypto.hkdfExpandLabel prk1 "quic key" context256 8161) .invalidContext

  -- RFC 8439 section 2.3.2 ChaCha20 block.
  let chachaBlockKey :=
    bytesOfHex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  let chachaBlockNonce := bytesOfHex "000000090000004a00000000"
  check "chacha20-block-rfc8439-2-3-2" <|
    hexEq (ScCrypto.chacha20Block chachaBlockKey chachaBlockNonce 1)
      ("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" ++
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")

  -- RFC 8439 section 2.8.2 ChaCha20-Poly1305 AEAD, plus the empty message.
  let chachaKey :=
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
  let chachaNonce := "070000004041424344454647"
  let chachaAad := "50515253c0c1c2c3c4c5c6c7"
  let chachaPlaintext :=
    "4c616469657320616e642047656e746c656d656e206f662074686520636c617373" ++
      "206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c" ++
      "79206f6e652074697020666f7220746865206675747572652c2073756e73637265" ++
      "656e20776f756c642062652069742e"
  check "aead-chacha20poly1305-rfc8439-2-8-2" <|
    vectorOk .chacha20Poly1305 chachaKey chachaNonce chachaAad chachaPlaintext
      ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" ++
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" ++
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" ++
        "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd060" ++
        "0691")
  check "aead-chacha20poly1305-empty" <|
    vectorOk .chacha20Poly1305 chachaKey chachaNonce "" ""
      "a0784d7a4716f3feb4f64e7f4b39bf04"

  -- NIST AES-GCM test cases 1, 2, 4 (AES-128) and 13, 16 (AES-256).
  let aes128Key := "00000000000000000000000000000000"
  let aes256Key :=
    "0000000000000000000000000000000000000000000000000000000000000000"
  let zeroNonce := "000000000000000000000000"
  let gcmNonce := "cafebabefacedbaddecaf888"
  let gcmAad := "feedfacedeadbeeffeedfacedeadbeefabaddad2"
  let gcmPlaintext :=
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" ++
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
  let aes256Key16 :=
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
  check "aead-aes128gcm-nist-tc1" <|
    vectorOk .aes128Gcm aes128Key zeroNonce "" ""
      "58e2fccefa7e3061367f1d57a4e7455a"
  check "aead-aes128gcm-nist-tc2" <|
    vectorOk .aes128Gcm aes128Key zeroNonce ""
      "00000000000000000000000000000000"
      "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
  check "aead-aes128gcm-nist-tc4" <|
    vectorOk .aes128Gcm "feffe9928665731c6d6a8f9467308308" gcmNonce gcmAad gcmPlaintext
      ("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e" ++
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc" ++
        "3221a5db94fae95ae7121a47")
  check "aead-aes256gcm-nist-tc13" <|
    vectorOk .aes256Gcm aes256Key zeroNonce "" ""
      "530f8afbc74536b9a963b4f1c4cb738b"
  check "aead-aes256gcm-nist-tc16" <|
    vectorOk .aes256Gcm aes256Key16 gcmNonce gcmAad gcmPlaintext
      ("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" ++
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece" ++
        "0f4e1768cddf8853bb2d551b")

  -- AEAD key, nonce, ciphertext, and authentication error cases.
  let aeadAad := bytesOfHex "aabbcc"
  let aeadPlaintext := bytesOfHex "00112233445566778899aabbccddeeff"
  let aes128KeyBytes := bytesOfHex aes128Key
  let aes256KeyBytes := bytesOfHex aes256Key
  let zeroNonceBytes := bytesOfHex zeroNonce
  for (name, ok) in
      aeadErrorCases "aes128gcm" .aes128Gcm aes128KeyBytes zeroNonceBytes
        aeadAad aeadPlaintext do
    check name ok
  for (name, ok) in
      aeadErrorCases "aes256gcm" .aes256Gcm aes256KeyBytes zeroNonceBytes
        aeadAad aeadPlaintext do
    check name ok
  for (name, ok) in
      aeadErrorCases "chacha20poly1305" .chacha20Poly1305 aes256KeyBytes zeroNonceBytes
        aeadAad aeadPlaintext do
    check name ok

  -- AES-ECB single-block vectors and error cases.
  let ecbKey128 := bytesOfHex "000102030405060708090a0b0c0d0e0f"
  let ecbKey256 :=
    bytesOfHex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  let ecbBlock := bytesOfHex "00112233445566778899aabbccddeeff"
  check "aes-ecb-fips197-c1" <|
    hexEq (ScCrypto.aesEcbEncryptBlock ecbKey128 ecbBlock)
      "69c4e0d86a7b0430d8cdb78070b4c55a"
  check "aes-ecb-fips197-c3" <|
    hexEq (ScCrypto.aesEcbEncryptBlock ecbKey256 ecbBlock)
      "8ea2b7ca516745bfeafc49904b496089"
  check "aes-ecb-invalid-key-lengths" <|
    isError (ScCrypto.aesEcbEncryptBlock ByteArray.empty ecbBlock) .invalidKeyLength &&
    isError (ScCrypto.aesEcbEncryptBlock (sliceBytes ecbKey128 0 15) ecbBlock)
      .invalidKeyLength &&
    isError (ScCrypto.aesEcbEncryptBlock (ecbKey128 ++ repeatByte 1 0) ecbBlock)
      .invalidKeyLength &&
    isError (ScCrypto.aesEcbEncryptBlock (repeatByte 31 0) ecbBlock) .invalidKeyLength &&
    isError (ScCrypto.aesEcbEncryptBlock (repeatByte 33 0) ecbBlock) .invalidKeyLength
  check "aes-ecb-invalid-block-lengths" <|
    isError (ScCrypto.aesEcbEncryptBlock ecbKey128 ByteArray.empty)
      .invalidBlockLength &&
    isError (ScCrypto.aesEcbEncryptBlock ecbKey128 (sliceBytes ecbBlock 0 15))
      .invalidBlockLength &&
    isError (ScCrypto.aesEcbEncryptBlock ecbKey128 (ecbBlock ++ repeatByte 1 0))
      .invalidBlockLength
  check "aes-ecb-precedence-key-before-block" <|
    isError (ScCrypto.aesEcbEncryptBlock (sliceBytes ecbKey128 0 15) ByteArray.empty)
      .invalidKeyLength

  -- ChaCha20 block error cases.
  let chachaKeyBytes := bytesOfHex chachaKey
  let chachaNonceBytes := bytesOfHex chachaNonce
  check "chacha20-block-invalid-key-lengths" <|
    isError (ScCrypto.chacha20Block ByteArray.empty chachaNonceBytes 0)
      .invalidKeyLength &&
    isError (ScCrypto.chacha20Block (sliceBytes chachaKeyBytes 0 31) chachaNonceBytes 0)
      .invalidKeyLength &&
    isError (ScCrypto.chacha20Block (chachaKeyBytes ++ repeatByte 1 0) chachaNonceBytes 0)
      .invalidKeyLength
  check "chacha20-block-invalid-nonce-lengths" <|
    isError (ScCrypto.chacha20Block chachaKeyBytes ByteArray.empty 0)
      .invalidNonceLength &&
    isError (ScCrypto.chacha20Block chachaKeyBytes (sliceBytes chachaNonceBytes 0 11) 0)
      .invalidNonceLength &&
    isError (ScCrypto.chacha20Block chachaKeyBytes (chachaNonceBytes ++ repeatByte 1 0) 0)
      .invalidNonceLength
  check "chacha20-block-precedence-key-before-nonce" <|
    isError (ScCrypto.chacha20Block ByteArray.empty ByteArray.empty 0)
      .invalidKeyLength

  -- OS random bytes: zero-length empty, requested length, and the INT_MAX guard.
  let zeroRandom ← ScCrypto.randomBytes 0
  check "random-zero-empty" <|
    match zeroRandom with
    | .ok bytes => bytes.size == 0
    | .error _ => false
  let oneRandom ← ScCrypto.randomBytes 1
  check "random-length-1" <|
    match oneRandom with
    | .ok bytes => bytes.size == 1
    | .error _ => false
  let fullRandom ← ScCrypto.randomBytes 32
  check "random-length-32" <|
    match fullRandom with
    | .ok bytes => bytes.size == 32
    | .error _ => false
  let overRandom ← ScCrypto.randomBytes 2147483648
  check "random-over-limit" <|
    isError overRandom .invalidOutputLength

  -- RFC 9001 Appendix A.1 initial secrets and labels.
  let initialSalt := bytesOfHex "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"
  let clientDcid := bytesOfHex "8394c8f03e515708"
  let initialSecret := ScCrypto.hkdfExtract initialSalt clientDcid
  check "rfc9001-initial-secret" <|
    bytesHexEq initialSecret
      "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
  let clientSecretResult := ScCrypto.hkdfExpandLabel initialSecret "client in" ByteArray.empty 32
  check "rfc9001-client-initial-secret" <|
    hexEq clientSecretResult
      "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
  let clientSecret := orEmpty clientSecretResult
  let serverSecretResult := ScCrypto.hkdfExpandLabel initialSecret "server in" ByteArray.empty 32
  check "rfc9001-server-initial-secret" <|
    hexEq serverSecretResult
      "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
  let serverSecret := orEmpty serverSecretResult
  check "rfc9001-hkdf-label-client-in" <|
    hexEq (ScCrypto.hkdfExpand initialSecret
      (bytesOfHex "00200f746c73313320636c69656e7420696e00") 32)
      "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
  check "rfc9001-hkdf-label-server-in" <|
    hexEq (ScCrypto.hkdfExpand initialSecret
      (bytesOfHex "00200f746c7331332073657276657220696e00") 32)
      "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
  check "rfc9001-hkdf-label-quic-key" <|
    hexEq (ScCrypto.hkdfExpand clientSecret
      (bytesOfHex "00100e746c7331332071756963206b657900") 16)
      "1f369613dd76d5467730efcbe3b1a22d"
  check "rfc9001-hkdf-label-quic-iv" <|
    hexEq (ScCrypto.hkdfExpand clientSecret
      (bytesOfHex "000c0d746c733133207175696320697600") 12)
      "fa044b2f42a3fd3b46fb255c"
  check "rfc9001-hkdf-label-quic-hp" <|
    hexEq (ScCrypto.hkdfExpand clientSecret
      (bytesOfHex "00100d746c733133207175696320687000") 16)
      "9f50449e04a0e810283a1e9933adedd2"
  let clientKey := orEmpty (ScCrypto.hkdfExpandLabel clientSecret "quic key" ByteArray.empty 16)
  let clientIv := orEmpty (ScCrypto.hkdfExpandLabel clientSecret "quic iv" ByteArray.empty 12)
  let clientHp := orEmpty (ScCrypto.hkdfExpandLabel clientSecret "quic hp" ByteArray.empty 16)
  let serverKey := orEmpty (ScCrypto.hkdfExpandLabel serverSecret "quic key" ByteArray.empty 16)
  let serverIv := orEmpty (ScCrypto.hkdfExpandLabel serverSecret "quic iv" ByteArray.empty 12)
  let serverHp := orEmpty (ScCrypto.hkdfExpandLabel serverSecret "quic hp" ByteArray.empty 16)
  check "rfc9001-client-key" (bytesHexEq clientKey "1f369613dd76d5467730efcbe3b1a22d")
  check "rfc9001-client-iv" (bytesHexEq clientIv "fa044b2f42a3fd3b46fb255c")
  check "rfc9001-client-hp" (bytesHexEq clientHp "9f50449e04a0e810283a1e9933adedd2")
  check "rfc9001-server-key" (bytesHexEq serverKey "cf3a5331653c364c88f0f379b6067e37")
  check "rfc9001-server-iv" (bytesHexEq serverIv "0ac1493ca1905853b0bba03e")
  check "rfc9001-server-hp" (bytesHexEq serverHp "c206b8d9b9f0f37644430b490eeaa314")

  -- RFC 9001 Appendix A.2 client Initial packet at the primitive boundary.
  let a2Payload := padTo (bytesOfHex a2PayloadHex) 1162
  let a2Header := bytesOfHex "c300000001088394c8f03e5157080000449e00000002"
  let a2Nonce := xorBytes clientIv (pnBytes12 2)
  check "rfc9001-a2-client-initial-nonce" <|
    bytesHexEq a2Nonce "fa044b2f42a3fd3b46fb255e"
  let a2SealedResult :=
    ScCrypto.aeadSeal .aes128Gcm clientKey a2Nonce a2Header a2Payload
  let a2Sealed := orEmpty a2SealedResult
  let a2ExpectedPacket := bytesOfHex a2PacketHex
  let a2ExpectedSealed := sliceBytes a2ExpectedPacket 22 (a2ExpectedPacket.size - 22)
  check "rfc9001-a2-client-initial-seal" <|
    a2Sealed.size == a2ExpectedSealed.size && a2Sealed == a2ExpectedSealed
  check "rfc9001-a2-client-initial-open" <|
    match ScCrypto.aeadOpen .aes128Gcm clientKey a2Nonce a2Header a2Sealed with
    | .ok plaintext => plaintext == a2Payload
    | .error _ => false
  let a2Sample := sliceBytes a2Sealed 0 16
  check "rfc9001-a2-client-initial-sample" <|
    bytesHexEq a2Sample "d1b1c98dd7689fb8ec11d242b123dc9b"
  let a2MaskBlock := orEmpty (ScCrypto.aesEcbEncryptBlock clientHp a2Sample)
  check "rfc9001-a2-client-initial-mask" <|
    a2MaskBlock.size == 16 &&
      bytesHexEq (sliceBytes a2MaskBlock 0 5) "437b9aec36"
  let a2ProtectedHeader := applyHeaderMask a2Header a2MaskBlock 18 4
  check "rfc9001-a2-client-initial-header" <|
    bytesHexEq a2ProtectedHeader
      "c000000001088394c8f03e5157080000449e7b9aec34"
  check "rfc9001-a2-client-initial-packet" <|
    a2ProtectedHeader ++ a2Sealed == a2ExpectedPacket

  -- RFC 9001 Appendix A.3 server Initial packet at the primitive boundary.
  let a3Payload := bytesOfHex a3PayloadHex
  let a3Header := bytesOfHex "c1000000010008f067a5502a4262b50040750001"
  let a3Nonce := xorBytes serverIv (pnBytes12 1)
  check "rfc9001-a3-server-initial-nonce" <|
    bytesHexEq a3Nonce "0ac1493ca1905853b0bba03f"
  let a3SealedResult :=
    ScCrypto.aeadSeal .aes128Gcm serverKey a3Nonce a3Header a3Payload
  let a3Sealed := orEmpty a3SealedResult
  let a3ExpectedPacket := bytesOfHex a3PacketHex
  let a3ExpectedSealed := sliceBytes a3ExpectedPacket 20 (a3ExpectedPacket.size - 20)
  check "rfc9001-a3-server-initial-seal" <|
    a3Sealed.size == a3ExpectedSealed.size && a3Sealed == a3ExpectedSealed
  check "rfc9001-a3-server-initial-open" <|
    match ScCrypto.aeadOpen .aes128Gcm serverKey a3Nonce a3Header a3Sealed with
    | .ok plaintext => plaintext == a3Payload
    | .error _ => false
  let a3Sample := sliceBytes a3Sealed 2 16
  check "rfc9001-a3-server-initial-sample" <|
    bytesHexEq a3Sample "2cd0991cd25b0aac406a5816b6394100"
  let a3MaskBlock := orEmpty (ScCrypto.aesEcbEncryptBlock serverHp a3Sample)
  check "rfc9001-a3-server-initial-mask" <|
    a3MaskBlock.size == 16 &&
      bytesHexEq (sliceBytes a3MaskBlock 0 5) "2ec0d8356a"
  let a3ProtectedHeader := applyHeaderMask a3Header a3MaskBlock 18 2
  check "rfc9001-a3-server-initial-header" <|
    bytesHexEq a3ProtectedHeader "cf000000010008f067a5502a4262b5004075c0d9"
  check "rfc9001-a3-server-initial-packet" <|
    a3ProtectedHeader ++ a3Sealed == a3ExpectedPacket

  -- RFC 9001 Appendix A.5 ChaCha20-Poly1305 short header packet.
  let a5Secret :=
    bytesOfHex "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"
  let a5Key := orEmpty (ScCrypto.hkdfExpandLabel a5Secret "quic key" ByteArray.empty 32)
  let a5Iv := orEmpty (ScCrypto.hkdfExpandLabel a5Secret "quic iv" ByteArray.empty 12)
  let a5Hp := orEmpty (ScCrypto.hkdfExpandLabel a5Secret "quic hp" ByteArray.empty 32)
  let a5Ku := orEmpty (ScCrypto.hkdfExpandLabel a5Secret "quic ku" ByteArray.empty 32)
  check "rfc9001-a5-key" <|
    bytesHexEq a5Key "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"
  check "rfc9001-a5-iv" (bytesHexEq a5Iv "e0459b3474bdd0e44a41c144")
  check "rfc9001-a5-hp" <|
    bytesHexEq a5Hp "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"
  check "rfc9001-a5-ku" <|
    bytesHexEq a5Ku "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"
  let a5Pn : UInt32 := 654360564
  let a5Nonce := xorBytes a5Iv (pnBytes12 a5Pn)
  check "rfc9001-a5-nonce" (bytesHexEq a5Nonce "e0459b3474bdd0e46d417eb0")
  let a5Header := bytesOfHex "4200bff4"
  let a5Plaintext := bytesOfHex "01"
  let a5Sealed :=
    orEmpty (ScCrypto.aeadSeal .chacha20Poly1305 a5Key a5Nonce a5Header a5Plaintext)
  check "rfc9001-a5-ciphertext" <|
    bytesHexEq a5Sealed "655e5cd55c41f69080575d7999c25a5bfb"
  check "rfc9001-a5-open" <|
    match ScCrypto.aeadOpen .chacha20Poly1305 a5Key a5Nonce a5Header a5Sealed with
    | .ok plaintext => plaintext == a5Plaintext
    | .error _ => false
  let a5Sample := sliceBytes a5Sealed 1 16
  check "rfc9001-a5-sample" <|
    bytesHexEq a5Sample "5e5cd55c41f69080575d7999c25a5bfb"
  let counterBytes := sliceBytes a5Sample 0 4
  let counterNat := counterBytes[0]!.toNat + counterBytes[1]!.toNat * 256 +
    counterBytes[2]!.toNat * 65536 + counterBytes[3]!.toNat * 16777216
  let a5Counter := UInt32.ofNat counterNat
  let a5BlockNonce := sliceBytes a5Sample 4 12
  let a5MaskBlock := orEmpty (ScCrypto.chacha20Block a5Hp a5BlockNonce a5Counter)
  let a5Mask := sliceBytes a5MaskBlock 0 5
  check "rfc9001-a5-mask" <|
    a5MaskBlock.size == 64 && bytesHexEq a5Mask "aefefe7d03"
  let a5ProtectedHeader := applyHeaderMask a5Header a5Mask 1 3
  check "rfc9001-a5-header" (bytesHexEq a5ProtectedHeader "4cfe4189")
  check "rfc9001-a5-packet" <|
    bytesHexEq (a5ProtectedHeader ++ a5Sealed)
      "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"

  -- RSA-SHA256 PKCS#1 v1.5 signing: OpenSSL cross-check and typed refusals.
  let rsaMessage : ByteArray :=
    "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2lnbmF0dXJl".toUTF8
  check "rsa-sign-pkcs1v15-sha256-jwt-message" <|
    hexEq (ScCrypto.rsaSignPkcs1v15Sha256 rsaTestKeyPem rsaMessage)
      ("0a2967e8e8db415b3aa4548bd7d8be58a58e72e3a1325e62d1d6d462fdbce68f" ++
        "20865b0fc8da0c9d44bf5d07aed7ccac5063b82daf7f751474b281d6847b3cb2" ++
        "75c740852b14db5f35b4b18b2ee2e285ab358be179cf825b13b4125a61a6f717" ++
        "cba3b2207ed5e84f8b191631ccc8398db73f7d766637c7ed5c280581a5e59591" ++
        "1e70941678159c15c2b3aeb817446c7e60fd6b2c6866ea5d111c543a3421fdc6" ++
        "8d8f2f18b1fbcf61ae72e7f59c6711540332d719048c14679f107ab7e4b2e591" ++
        "4c1ae56dd8826c075c2fbb7920c4b46a37ec2cda1468875f877ea83909800a3f" ++
        "0a02857879f4a3d016ba5caea8379a7927bca103ae63389de99f2e0978af44e1")
  check "rsa-sign-pkcs1v15-sha256-empty-message" <|
    hexEq (ScCrypto.rsaSignPkcs1v15Sha256 rsaTestKeyPem ByteArray.empty)
      ("a2cd152c9506326f3dd24dcf8a0314e7b9e7c125b48e830fcfe2111dffe170b5" ++
        "39ab322e88738ebcee60b637f13c30c2dfde5dbd7aa5ce19cdb6c0f0dcc2cb07" ++
        "3cbd27ce1417d048f8bac3e2a5b6c284d6270ce72674c2a3bc14ef8eb943d8b5" ++
        "7c368d9287c57e0dd0446ff786590e03a29501f53152b133accdd1e0fbbccca5" ++
        "27237894c7d73e030dce248003edfad6317a282d628d25324d8fef777e03ebf1" ++
        "acdd9d5fb36f40aa3878cf3d29ab476c81683037576f1ddf9884aa832cc74f77" ++
        "ad0ea754aa87760b4f0c99df9cfe5abafa311087bd80f5f8fda114639780f23e" ++
        "cbee644c313eb10c30c4cf1ccd4d308793a5e0edc19ec13164520b01f281e03a")
  check "rsa-sign-error-to-string" <|
    toString (ScCrypto.CryptoError.invalidPrivateKeyPem) ==
      "invalid private key PEM" &&
    toString (ScCrypto.CryptoError.unsupportedPrivateKey) ==
      "unsupported private key" &&
    toString (ScCrypto.CryptoError.signingFailed) == "signing failed"
  let rsaMalformedPems := [
    ("empty", ""),
    ("garbage", "not a PEM private key"),
    ("truncated", "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADAN"),
    ("encrypted-no-passphrase", rsaEncryptedKeyPem),
    ("invalid-body", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
  ]
  for (name, pem) in rsaMalformedPems do
    check s!"rsa-sign-malformed-{name}" <|
      isError (ScCrypto.rsaSignPkcs1v15Sha256 pem rsaMessage)
        .invalidPrivateKeyPem
  check "rsa-sign-ec-key-refused" <|
    isError (ScCrypto.rsaSignPkcs1v15Sha256 rsaEcKeyPem rsaMessage)
      .unsupportedPrivateKey
  check "rsa-sign-rsa-pss-key-refused" <|
    isError (ScCrypto.rsaSignPkcs1v15Sha256 rsaPssKeyPem rsaMessage)
      .unsupportedPrivateKey
  check "rsa-sign-signing-failure" <|
    isError (ScCrypto.rsaSignPkcs1v15Sha256 rsaSmallKeyPem rsaMessage)
      .signingFailed

  let count ← failures.get
  if count == 0 then
    IO.println "sc-crypto-vectors: all cases passed"
    return 0
  else
    IO.println s!"sc-crypto-vectors: {count} failure(s)"
    return 1
