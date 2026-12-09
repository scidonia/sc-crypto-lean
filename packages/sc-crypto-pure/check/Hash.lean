import ScCrypto

/-!
The differential probe. One message arrives as an argument and the HMAC key as
`SC_CRYPTO_HMAC_KEY`; the program prints the SHA-256 hex and the HMAC-SHA256 hex. The same
source is compiled against both packages, so two runs over one input compare the pure and
OpenSSL SHA-256 paths.
-/

def main (args : List String) : IO UInt32 := do
  let message := ((args.head?).getD "").toUTF8
  let key := ((← IO.getEnv "SC_CRYPTO_HMAC_KEY").getD "").toUTF8
  IO.println (ScCrypto.sha256Hex message)
  IO.println (ScCrypto.hexLower (ScCrypto.hmacSha256 key message))
  return 0
