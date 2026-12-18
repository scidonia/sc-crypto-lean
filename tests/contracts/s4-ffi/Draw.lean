import ScCrypto

private def draw : Nat → IO (Except ScCrypto.CryptoError ByteArray) := ScCrypto.randomBytes

def main : IO UInt32 := do
  if let .ok bytes ← draw 32 then
    let hex := ScCrypto.hexLower bytes
    if bytes.size == 32 && hex.length == 64 &&
        hex.toList.all (fun c => ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')) then
      IO.println hex
      return 0
  return 1
