import ScCrypto

def main : IO UInt32 := do
  let _ := ScCrypto.hkdfExtract ByteArray.empty ByteArray.empty
  IO.println "FAIL pure-refuse compiled"
  return 1
