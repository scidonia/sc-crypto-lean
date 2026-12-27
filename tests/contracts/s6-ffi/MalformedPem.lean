import ScCrypto

private def rsaEncryptedKeyPem : String := String.join [
  "-----BEGIN ENCRYPTED PRIVATE KEY-----\n",
  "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\n",
  "-----END ENCRYPTED PRIVATE KEY-----\n",
]

private def isInvalidPem (result : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match result with
  | .error err => err == .invalidPrivateKeyPem
  | .ok _ => false

def main : IO UInt32 := do
  let message := "malformed-pem-probe".toUTF8
  let cases : List (String × String) := [
    ("rsa-malformed-empty", ""),
    ("rsa-malformed-garbage", "not a PEM private key"),
    ("rsa-malformed-truncated", "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADAN\n"),
    ("rsa-malformed-invalid-body",
      "-----BEGIN PRIVATE KEY-----\n!!!!not-base64-body!!!!\n-----END PRIVATE KEY-----\n"),
    ("rsa-malformed-encrypted-no-prompt-sentinel", rsaEncryptedKeyPem)
  ]
  let mut allOk := true
  for (name, pem) in cases do
    if isInvalidPem (ScCrypto.rsaSignPkcs1v15Sha256 pem message) then
      IO.println s!"PASS {name}"
    else
      IO.println s!"FAIL {name}"
      allOk := false
  if allOk then
    IO.println "s6-malformed: all cases passed"
    return 0
  else
    return 1
