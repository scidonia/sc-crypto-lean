import ScCrypto

private def allErrors : List ScCrypto.CryptoError := [
  ScCrypto.CryptoError.invalidKeyLength,
  ScCrypto.CryptoError.invalidNonceLength,
  ScCrypto.CryptoError.invalidCiphertextLength,
  ScCrypto.CryptoError.invalidBlockLength,
  ScCrypto.CryptoError.invalidOutputLength,
  ScCrypto.CryptoError.invalidLabel,
  ScCrypto.CryptoError.invalidContext,
  ScCrypto.CryptoError.authenticationFailed,
  ScCrypto.CryptoError.entropyUnavailable
]

private def casesDistinct : Bool :=
  allErrors.all fun a =>
    ((a == a) && decide (a = a)) &&
      allErrors.all fun b =>
        (a == b) || ((a != b) && decide (a ≠ b))

private def reprPresent : Bool :=
  allErrors.all fun e => (toString (repr e)).length > 0

private def toStringPresent : Bool :=
  allErrors.all fun e => (toString e).length > 0

private def isPrefix (needle hay : List Char) : Bool :=
  match needle, hay with
  | [], _ => true
  | _, [] => false
  | a :: as, b :: bs => a == b && isPrefix as bs

private def containsSub (needle hay : List Char) : Bool :=
  match hay with
  | [] => needle.isEmpty
  | _ :: rest => isPrefix needle hay || containsSub needle rest

private def containsText (haystack needle : String) : Bool :=
  containsSub needle.toList haystack.toList

private def isInvalidOutputLength (r : Except ScCrypto.CryptoError ByteArray) : Bool :=
  match r with
  | .error .invalidOutputLength => true
  | _ => false

def main : IO UInt32 := do
  let failures ← IO.mkRef 0
  let check (name : String) (ok : Bool) : IO Unit := do
    if ok then
      IO.println s!"PASS {name}"
    else do
      failures.modify (· + 1)
      IO.println s!"FAIL {name}"

  let canary := "CANARY-PRK-DO-NOT-LEAK".toUTF8
  let overLimit := ScCrypto.hkdfExpand canary ByteArray.empty 8161
  let overLimitText :=
    match overLimit with
    | .error e => toString e
    | .ok _ => ""
  let noSecret :=
    overLimitText.length > 0 &&
      !containsText overLimitText "CANARY-PRK-DO-NOT-LEAK" &&
      !containsText overLimitText (ScCrypto.hexLower canary) &&
      !containsText overLimitText (ScCrypto.base64 canary)

  check "err-cases-distinct" casesDistinct
  check "err-repr-present" reprPresent
  check "err-tostring-nonempty-nonsecret" (toStringPresent && noSecret)
  check "err-hkdf-typed-refusal" (isInvalidOutputLength overLimit)

  let count ← failures.get
  if count == 0 then
    IO.println "s1-err: all cases passed"
    return 0
  else
    IO.println s!"s1-err: {count} failure(s)"
    return 1
