import ScCrypto

private def ecKeyPem : String := String.join [
  "-----BEGIN PRIVATE KEY-----\n",
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxENOzMynyjKly87c\n",
  "Rb0pWDCrDvi1SPh2DwBjmVVWRnmhRANCAASAYMpgLhwApWmU4KdHpxyFZ5/jE9ap\n",
  "dolBvAlyedJegtMrEeRvLqhkX1E/jIDK9ZCs8IxT49uaWHteXxM5FgvM\n",
  "-----END PRIVATE KEY-----\n",
]

private def rsaPssKeyPem : String := String.join [
  "-----BEGIN PRIVATE KEY-----\n",
  "MIIEvQIBADALBgkqhkiG9w0BAQoEggSpMIIEpQIBAAKCAQEAtUUqf5y1juQhQI4B\n",
  "1a1E9lWyREl/r3PiOSXVt6dfVn3XUe8ILmSW916fwF3ZiHnrEfZr7jEiO1Y68KN+\n",
  "++G3eGArrbVGZlU/wCcGJq7ZKBtVS45lOpN112KW2QSNM5aPDYMrnwpRxxwlkg1v\n",
  "CAl4gW7IrhvwG43Ybvi6c9aoNBZlx4pKzsKApsjqMgjwUdnYSiWMYkvDXwqOlabE\n",
  "pbNtxAgtTXJwv9Q+eVNgYWN0yqaD0qlUVUw86ZqQiRy84gw2MsjkvhdMloxMV3RN\n",
  "WMXzvC0EIfpTMkgM321WHyYDovd0qteEqyhCCmIlRbqh/G6kr1gciFMu+zNF9w1x\n",
  "2/8d9wIDAQABAoIBAAZGi58ARlVKwXos4jC10SwNKpLI3fUC1LcKOLqW93kb+jN7\n",
  "hT5SX9ssGT5rrAWfxLJKDwqDIPPRYqZS+5rmj9BlR4FkfMaQ2lEMQbR7W9aZ2Bfk\n",
  "N3iDrfWehX7dAs9TS/Fye1F1yY4bkgT3iFD3W9w4K90XrvYhsMz4gFv/ogeSqp0A\n",
  "2m0xww50Szcs6eWPw/1dh4XuS6InCMtL6ujTkzjDKgskaUiYDCXk44xTgZ/Rod5m\n",
  "gybzGvu32HUAFu4sZX9jtm1LLhP5Wy4dUELKtA8c3gis4F9gczdAn2Z328OjEAPH\n",
  "X1K4czpuBMRnLnSNag/jlaRNZFF+m+Ko7YwSqIECgYEA7Xrm2LGMAM/ugE0tg4mP\n",
  "j02vfTbIBgazEN+4Dk77qln5I/aU+1U7qNt6QQM01XQVlJOigWkUdy7mDiI1K/EU\n",
  "GhW2HJwdVD2TkTIXXaLP0wmiHSAtsZgFvCQIXtO5W4kr54B16OfiIXnSK8F4AwOm\n",
  "aeyLYnMeZz0J//VA/JC6W6cCgYEAw2gUMLEs18XGt9T/AjEPY1YNgMN0hOEXn1jU\n",
  "Yw+hSsXb+KGB8VD4oeJVBfTuHS7IgewXP1Nqjb9mj7IdB9XD5NNfDQV2ThgLiAFz\n",
  "yTx41wb8WxLSYVX3Z3ts1zPwZDVoc0Ug64LPgq2bctmECoROOlz3VFj2oNqqWKtA\n",
  "7RUWNTECgYEAyNeCWI1/vEgeiz+6WF6EnUu0OQ+VhxMvafvq65781IuXW0T1psHk\n",
  "3OARut39VvEAN1HMw+mct1dglV903J7cw1rNU9DsNQyGuutEO5qwbOjexAcs3d+W\n",
  "KhHHSnuBbdrK2NUZ40oJQwqGJx9OYi46FadKEo8NjX5f8Kr4tSGpmk0CgYEAtJT5\n",
  "m6oQy/MdWwP/CnJ2SxHadrWqd6ZhI0R/OnDWWPiS+amgIXf33fsBIfkhGF0EtXSO\n",
  "Y1pebVKFoKQ0yenWGCDyhWEX3MHB3lWhQEafUfBFxJCXVZaRhdN9WT/Jl4H33hbz\n",
  "flIsHRL9Rl0X9nQgqzUA6LUybqLFrB3PaYoENPECgYEA5LyFG96CwgA5H5aWqvTF\n",
  "j6XntsooMN/YXmNIWVm4IDJBbbbHxyIZtlm9lv9ODkrEpFFz1CtFBEjIV4+KBrxl\n",
  "Y4vqHvSrp8URuM/ln49cWRW9lUntOhZoP6dc6B6X9lcyjxlcysei7h2C1DRwLPqI\n",
  "w6Nmsr9EJMid4dRZJEXUEeE=\n",
  "-----END PRIVATE KEY-----\n",
]

private def isUnsupportedKey (result : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match result with
  | .error err => err == .unsupportedPrivateKey
  | .ok _ => false

def main : IO UInt32 := do
  let message := "wrong-shape-probe".toUTF8
  let ecOk := isUnsupportedKey (ScCrypto.rsaSignPkcs1v15Sha256 ecKeyPem message)
  let pssOk := isUnsupportedKey (ScCrypto.rsaSignPkcs1v15Sha256 rsaPssKeyPem message)
  let mut allOk := true
  if ecOk then
    IO.println "PASS rsa-wrong-shape-ec"
  else
    IO.println "FAIL rsa-wrong-shape-ec"
    allOk := false
  if pssOk then
    IO.println "PASS rsa-wrong-shape-rsa-pss"
  else
    IO.println "FAIL rsa-wrong-shape-rsa-pss"
    allOk := false
  if allOk then
    IO.println "s6-wrong-shape: all cases passed"
    return 0
  else
    return 1
