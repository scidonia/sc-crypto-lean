import ScCrypto

def main : IO UInt32 := do
  let _ := ScCrypto.rsaSignPkcs1v15Sha256 "" ByteArray.empty
  IO.println "FAIL s6-pure-refuse compiled"
  return 1
