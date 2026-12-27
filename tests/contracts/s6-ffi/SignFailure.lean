import ScCrypto

private def smallRsaKeyPem : String := String.join [
  "-----BEGIN RSA PRIVATE KEY-----\n",
  "MIHxAgEAAjEArLHOo2WzbfKgyJQZuD9tNjqBEWmuNeoOqA2TmKmfk8E7ZPqT+B51\n",
  "oAKIHo8kzlsTAgMBAAECMBJYaS0udpstdSsZoInUIxPpryBca6dKj8sr7FdoEje4\n",
  "aDSkacRQE7fOKbE4x0SaAQIZAOYM+3XyK0C4ewezbNvO+MHIk7SNiXCWgQIZAMAs\n",
  "lyFzg+xF3hw+dbNMUwbmSEZSMOZvkwIYLPrw19jn2Bm6BIFykW/gd5NOPglGjDsB\n",
  "AhgcGmk/ixUPyGfi2X986Px7VdHb9skP6eECGCQYYf51/thI4ZnZ5siEQKag4GQa\n",
  "abIxXQ==\n",
  "-----END RSA PRIVATE KEY-----\n",
]

private def isSigningFailed (result : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match result with
  | .error err => err == .signingFailed
  | .ok _ => false

def main : IO UInt32 := do
  let message := "signing-failure-probe".toUTF8
  if isSigningFailed (ScCrypto.rsaSignPkcs1v15Sha256 smallRsaKeyPem message) then
    IO.println "PASS rsa-sign-failure"
    IO.println "s6-sign-failure: all cases passed"
    return 0
  else
    IO.println "FAIL rsa-sign-failure"
    return 1
