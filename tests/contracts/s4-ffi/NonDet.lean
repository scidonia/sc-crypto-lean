import ScCrypto

private def draw : Nat → IO (Except ScCrypto.CryptoError ByteArray) := ScCrypto.randomBytes

def main : IO UInt32 := do
  let mut seen : List String := []
  for _ in [0:8] do
    if let .ok bytes ← draw 32 then
      let hex := ScCrypto.hexLower bytes
      if bytes.size == 32 && hex.length == 64 &&
          hex.toList.all (fun c => ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')) &&
          !seen.contains hex then
        seen := hex :: seen
  if seen.length == 8 then
    IO.println "PASS rng-calls-distinct"
    IO.println "s4-nondet: all cases passed"
    return 0
  else
    IO.println "FAIL rng-calls-distinct"
    IO.println "s4-nondet: 1 failure(s)"
    return 1
