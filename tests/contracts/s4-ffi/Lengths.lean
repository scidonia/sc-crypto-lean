import ScCrypto

private def draw : Nat → IO (Except ScCrypto.CryptoError ByteArray) := ScCrypto.randomBytes

def main : IO UInt32 := do
  let mut failures := 0
  for n in [1, 15, 16, 17, 32, 64, 1024] do
    let result ← draw n
    let ok := match result with
      | .ok bytes => bytes.size == n
      | .error _ => false
    if ok then
      IO.println s!"PASS rng-length-{n}"
    else
      failures := failures + 1
      IO.println s!"FAIL rng-length-{n}"
  if failures == 0 then
    IO.println "s4-lengths: all cases passed"
    return 0
  else
    IO.println s!"s4-lengths: {failures} failure(s)"
    return 1
