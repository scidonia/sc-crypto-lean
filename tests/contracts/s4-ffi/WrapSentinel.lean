import ScCrypto

private def draw : Nat → IO (Except ScCrypto.CryptoError ByteArray) := ScCrypto.randomBytes

def main : IO UInt32 := do
  let cases : List (Nat × String) := [
    (16, "3c434a51585f666d747b828990979ea5"),
    (32, "3c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e15")]
  let mut failures := 0
  for (n, expected) in cases do
    let result ← draw n
    let ok := match result with
      | .ok bytes => bytes.size == n && ScCrypto.hexLower bytes == expected
      | .error _ => false
    if ok then
      IO.println s!"PASS rng-wrap-sentinel-{n}"
    else
      failures := failures + 1
      IO.println s!"FAIL rng-wrap-sentinel-{n}"
  if failures == 0 then
    IO.println "s4-wrap-sentinel: all cases passed"
    return 0
  else
    IO.println s!"s4-wrap-sentinel: {failures} failure(s)"
    return 1
