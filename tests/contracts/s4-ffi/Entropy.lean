import ScCrypto

private def draw : Nat → IO (Except ScCrypto.CryptoError ByteArray) := ScCrypto.randomBytes

def main : IO UInt32 := do
  let mut failures := 0
  for n in [1, 16, 32, 64] do
    match ← draw n with
    | .error .entropyUnavailable => IO.println s!"PASS rng-entropy-{n}"
    | _ =>
      failures := failures + 1
      IO.println s!"FAIL rng-entropy-{n}"
  if failures == 0 then
    IO.println "s4-entropy: all cases passed"
    return 0
  else
    IO.println s!"s4-entropy: {failures} failure(s)"
    return 1
