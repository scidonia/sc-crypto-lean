import ScCrypto

private def draw : Nat → IO (Except ScCrypto.CryptoError ByteArray) := ScCrypto.randomBytes

def main : IO UInt32 := do
  let zero ← draw 0
  let positive ← draw 1
  let empty := match zero with
    | .ok bytes => bytes.size == 0
    | .error _ => false
  let wrapActive := match positive with
    | .error .entropyUnavailable => true
    | _ => false
  IO.println (if empty then "PASS rng-zero-empty" else "FAIL rng-zero-empty")
  IO.println (if wrapActive then "PASS rng-zero-wrap-active" else "FAIL rng-zero-wrap-active")
  let failures := (if empty then 0 else 1) + (if wrapActive then 0 else 1)
  if failures == 0 then
    IO.println "s4-zero: all cases passed"
    return 0
  else
    IO.println s!"s4-zero: {failures} failure(s)"
    return 1
