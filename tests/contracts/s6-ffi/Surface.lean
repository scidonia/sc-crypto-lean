import ScCrypto

private def rsaSignSignature :
    String → ByteArray → Except ScCrypto.CryptoError ByteArray :=
  ScCrypto.rsaSignPkcs1v15Sha256

private def rsaKeyPem : String := String.join [
  "-----BEGIN PRIVATE KEY-----\n",
  "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCiledK5UAJLHTt\n",
  "aMqt5sknmbrqB8eDEXYelJVSgecHohHPZT8CYU7mjmbqRgggalCTRKazrknE7HKU\n",
  "57oGBnG1yPnip7O2J6GrW5iXzyPuoSTASJzYZoYSE/rJfDjZr/1EmubqAbxzewPi\n",
  "xl1irA8JLVom6X/VxksBggeDp3pm3TMhTh7WAMUDi8Uddeeh3hgM3XtjgyDod1eE\n",
  "wX/ogdsOYzq7mybc0hwAmAqke5Oz3FQSJKltkaw7CO8G6es19gNsAxr78YKmX350\n",
  "EOEIj/MRYVyqtOfygbdbWZinv70utX/NX+OGZgC5KIDuH+krXk0qJE278GLosABU\n",
  "tIuiyzzLAgMBAAECggEAJrlwlQikZ2r00KUgfSoWaD235M0EiqXKjf8Sz8uL9Of3\n",
  "uP+i8dSuf8CUJ6GVhu77kRANaoeNH3+3zNqilpPLWqJrTj5mUfD/kzpmTmYyZ0Bv\n",
  "afMBlJNaxIyIs5vISKUfvEruy/as5Y57vvRDQuC7VhK8wb7kyUyJCetoEcX+o+gT\n",
  "JzNsPkg0x6NkHEM0zT8Ml7lgU2gBPEq8Pu7mXTxGojTYViU1cfhHM3igfgKZQ59a\n",
  "0O77PVTlr5aZ7kbVC6mZzNDF1DRaZdevu2UUlvSJqyM1m0qenBzlHyjGcM4KEMiE\n",
  "ryo1Ufi5PTCxTpkr7BazfaYl/gmGv2rCAZeN8Ya5/QKBgQDdUHu15h4rZjM8sEHB\n",
  "M0M8OzdEI2DpNGPe2Z5AoLjRe/mRevY4oUnl9289NYDdOXn/ng6JoVNFrB9DMOJc\n",
  "NNJJ6kUUnvWz7xn57DI0jOiOCyaUzkiHghEGA0jiYC1iT7O/na1lzxOXDsj3xnT8\n",
  "ieViCWhcY7oO5GjxuRzPsil23QKBgQC8ER4wMmwAIIdeNbMzs12Qt7Z3uTpS236d\n",
  "G22NS1Vq6n+6HLXlKyDN+NPZhKznykBfyASjgNVEMy5t1jrvdFt0D61eNi13QAP/\n",
  "VanZR583kW/lrTxuoT03dup3B9cwY5430KjQrp7w77TZmgkJdUm5sy2WCo5/42tm\n",
  "vLIWuwRDxwKBgHKBVcCDU1C5DAF2YE8Jqtva93k1pMqD5LhEd/CQN4+LSVDQAdzC\n",
  "9m0ZXGCa8hWDy29J49OpuF/v8izdegCjA7pij2Nf61gxeYspfcBat2fmtQuAv139\n",
  "Gbm2sVsOz+xxuFqHxlNKlKQvbiNkdtrCrf/PRkOnBXj3DKUkVZfQYkuxAoGAKSOV\n",
  "dvWQqnZzJiiZCrYxwXZuc8IRAA8Do1pcnIveI4Uoa43cPEUy59uGfA6JxCp56nnW\n",
  "ie2kuUZ44Y37VmYdm0XSpskzKOLX/QLAJMeGDKHD2HoMviaHPZrFr0QHzo38DjmW\n",
  "tA9+tTW6Wd9YGrmNZxHK5wdoJJGa7N5aFp7SUAECgYAc/jMh0QTkq+gm7jwbbwno\n",
  "WeI65FYKQu4bwZt0PJ4RH9vquea4D8W9ast+m0sGW+em5gip1Wj++gZDLszJdQzI\n",
  "Tq9YIejcuLfdkEtfSib0UkbZsQYzD1j4gXRK7wNGRlEOCbLXMXfegzKHQOxge9OA\n",
  "E+tCABKyWhUtaWBXhtGCiQ==\n",
  "-----END PRIVATE KEY-----\n",
]

def main : IO UInt32 := do
  let _ : ScCrypto.CryptoError := .invalidPrivateKeyPem
  let _ : ScCrypto.CryptoError := .unsupportedPrivateKey
  let _ : ScCrypto.CryptoError := .signingFailed
  match rsaSignSignature rsaKeyPem "surface-check".toUTF8 with
  | .ok signature =>
    if signature.size > 0 then
      IO.println "PASS rsa-surface"
      return 0
    else
      IO.println "FAIL rsa-surface"
      return 1
  | .error _ =>
    IO.println "FAIL rsa-surface"
    return 1
