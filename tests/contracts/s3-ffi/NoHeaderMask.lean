import ScCrypto

#check ScCrypto.headerMask

def main : IO UInt32 := do
  IO.println "FAIL s3-refuse-headermask compiled"
  return 1
