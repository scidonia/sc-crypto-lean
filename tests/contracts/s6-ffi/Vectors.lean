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

private def rsaVectorJwtSigHex : String :=
  "45909580e7633ec49efc22ad828bedb49494a08847aa02bcfe2c0bc7f3d8afdce04f6026205149bc56a92f33b2817b257780b5105fedfd76bc77b78e405abe70" ++
  "60dd4cf4f9f3512204de05ae59e0db61fbcc3986d95e221caaaa00cd7b861e5bcfac4cdddf087f23d8099e773d89455759316f022bb138e00832599d9c34eaf8" ++
  "db1b3c4431d7bc4f5f6d191eb3e9d6dd124090ce97849ae3aa68929fc263273f3f13e001f768ed6105ea1511190f05dade69822140266eb88c8a81278747227b" ++
  "530e4787758c943f32293e2ed6893c6da208b8b975ede50e9618d106884230912b0ff150a9f1f2d4f353f766517e72fb9343ba8e9bc279aa3f2d8ca85dfac967"

private def rsaVectorEmptySigHex : String :=
  "3696f1b639f2f92ee05d014f9a726036dc5e326d3a3a73eebaa60170201a76c6d7f6730d560faecfda833adf970cfad5081c7cc28c5f7a30909d07794e93843a" ++
  "97f3fbdf3d9428fc02ce25ca89c33bbd1f0236d76b9a08dbb1a72e7bba143296027f4b8b3d77604227bcd57b93c33d96b4439879a50b6f3e02138d10885d3882" ++
  "d4669d36b55d89d896043535f9ddc2dc56596504d90855f972016c5aa0ed25b1085e1d5bccee295709cbb9990a3d8fdef5b687f16edad0453730b1d3979bc04f" ++
  "42504887f2b91d55cf7e1a015a351c020e2387661124e724242e27e12b6961e02ab051d8670fb73510377c156d6239f3a8776d0da85983cae1045466d5ff9764"

private def rsaVectorBinarySigHex : String :=
  "3a809b18d1b75ecf2107f3afb4c01bac14e53f3d0a8af44a8b9b0735bba7b7bca4c0cff71bdb5fbaad009f124f95b23bbdaadfdba38698c1d28ab00c69175155" ++
  "bbf14327ef8d09d2287bf42dfe5395fae4b36817b933a187cd06ee5f1589e08686fe04286f53c6e687b28c466eb2d20ea0687838005517f238a0b0be3039d41a" ++
  "99f4d40b262768def5647f8b511a4cd9d63cde51ebfacd2a350fd158303f234e30c62ed5f702085c6d77a72a01130a976f6ec5e149b7ab2018963669d92ca105" ++
  "4ba9720ceab888ac213e05e1d4c35587e17f1b96175383d035725aea18f9dbf0a6d56bf862915b37acdcc5cb2ab837a53df8bca839264909aec10d6591683f51"

private def signatureMatches (result : Except ScCrypto.CryptoError ByteArray)
    (expectedHex : String) : Bool :=
  match result with
  | .ok signature =>
    let expected := bytesOfHex expectedHex
    signature.size == expected.size && signature == expected &&
      ScCrypto.hexLower signature == expectedHex
  | .error _ => false

def main : IO UInt32 := do
  let binaryMessage := bytesOfHex "00010200ff7f80fe10deadbeef00"
  let cases : List (String × ByteArray × String) := [
    ("rsa-vector-jwt-ascii",
      "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2lnbmF0dXJl".toUTF8,
      rsaVectorJwtSigHex),
    ("rsa-vector-empty-message", ByteArray.empty, rsaVectorEmptySigHex),
    ("rsa-vector-binary-message", binaryMessage, rsaVectorBinarySigHex)
  ]
  let mut allOk := true
  for (name, message, expectedHex) in cases do
    if signatureMatches (ScCrypto.rsaSignPkcs1v15Sha256 rsaKeyPem message) expectedHex then
      IO.println s!"PASS {name}"
    else
      IO.println s!"FAIL {name}"
      allOk := false
  if allOk then
    IO.println "s6-vectors: all cases passed"
    return 0
  else
    return 1
