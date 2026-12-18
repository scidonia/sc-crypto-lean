import ScCrypto

private def draw : Nat → IO (Except ScCrypto.CryptoError ByteArray) := ScCrypto.randomBytes

def main : IO UInt32 := do
  let cases : List (String × Nat) := [("rng-over-intmax", 2147483648), ("rng-over-uint32", 4294967296)]
  let mut failures := 0
  for (name, n) in cases do
    match ← draw n with
    | .error .invalidOutputLength => IO.println s!"PASS {name}"
    | _ =>
      failures := failures + 1
      IO.println s!"FAIL {name}"
  if failures == 0 then
    IO.println "s4-overlimit: all cases passed"
    return 0
  else
    IO.println s!"s4-overlimit: {failures} failure(s)"
    return 1
