import ScCrypto

def main : IO UInt32 := do
  let digest := ScCrypto.sha256Hex "abc".toUTF8
  if digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" then
    IO.println s!"PASS pure-control {digest}"
    return 0
  else
    IO.println s!"FAIL pure-control {digest}"
    return 1
