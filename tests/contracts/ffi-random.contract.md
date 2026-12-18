# OS random bytes in sc-crypto-ffi

The consumer package links `-lcrypto` and uses the public signature
`ScCrypto.randomBytes : Nat → IO (Except ScCrypto.CryptoError ByteArray)`.

### Base checks

At `1183ccc29997213aeccc631367b389e5e61ec031`, the extracted tree contains the S4 fixtures
but no production changes. On the same Lake/Lean detector, `s4-control` checks the
byte-pinned SHA-256 digest of `abc` and prints
`PASS s4-control ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

For equivalent exposure, the public declarations and the `random|RAND_bytes|RAND|entropy|getrandom|urandom|CryptoError|Except`
search in both the FFI and pure packages show no OS-random or entropy-error boundary under
another name. The `sha256|hmacSha256` search matches in both packages, and the FFI
`extern_lib` builds only `c/sha256.c`.

### RNG1 — Positive requests return exactly the requested number of bytes

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over `ScCrypto.randomBytes` and
`ScCrypto.CryptoError`.

**Given:** The unwrapped `s4-lengths` consumer requests `1`, `15`, `16`, `17`, `32`, `64`,
and `1024` bytes in order.

**When:** The consumer runs `s4-lengths`.

**Then:** Every result is `.ok` with exactly the requested size. The process exits 0 and
prints `PASS rng-length-1`, `PASS rng-length-15`, `PASS rng-length-16`,
`PASS rng-length-17`, `PASS rng-length-32`, `PASS rng-length-64`, `PASS rng-length-1024`,
and `s4-lengths: all cases passed`. A mismatch prints `FAIL <name>` and exits 1.

**Why:** Callers requesting connection IDs, tokens, salts, or stateless-reset tokens need
exactly as many random bytes as they asked for.

**Reachability:** `new surface`.

**Base observation:** Absence evidence: in the extracted base tree, `s4-lengths` fails to
compile with unknown `ScCrypto.CryptoError` and `ScCrypto.randomBytes`. Detector-validity
control: the byte-pinned SHA-256 `s4-control` passes in the same tree on the same detector.
Equivalent exposure: the base inventory and search find no equivalent boundary.

**Expected failure where red:** Not applicable (`new surface`).

**Mock shape:** None; the consumer uses unwrapped OpenSSL `RAND_bytes`.

**Paths:** `tests/contracts/ffi-random.contract.md`, `tests/contracts/s4-ffi/lakefile.lean`,
`tests/contracts/s4-ffi/Lengths.lean`, `tests/contracts/s4-ffi/Control.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash -c 'cd tests/contracts/s4-ffi && lake build s4-lengths >/dev/null && lake exe s4-lengths'
```

### RNG2 — Random bytes vary across calls and processes

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over `ScCrypto.randomBytes` and
`ScCrypto.hexLower`, with a shell comparison of independent invocations.

**Given:** The unwrapped `s4-nondet` consumer requests 32 bytes eight times in one process
and formats each result with `ScCrypto.hexLower`. The unwrapped `s4-draw` consumer requests
32 bytes once and prints its 64-character lowercase hex, or exits 1 without output on error.

**When:** The consumer runs the check that invokes `s4-nondet` and then invokes `s4-draw`
twice in separate processes and compares their output.

**Then:** The eight outputs in one process are pairwise distinct, and `s4-nondet` exits 0
with `PASS rng-calls-distinct` and `s4-nondet: all cases passed`. The two separate process
outputs are distinct 64-character lowercase hex strings, and the check exits 0 with
`PASS rng-processes-distinct`. An error, a non-hex output, or a duplicate fails the check.

**Why:** A constant or repeatable stream across processes is not suitable for generating
connection IDs, tokens, salts, or stateless-reset tokens. Under independent uniform 256-bit
draws, the probability of a chance collision across these checks is at most `29 * 2^-256`.
Distinct outputs give empirical evidence of non-determinism, not a mathematical guarantee
of independence or OS backing. RNG4's link-time wrap control and the production OpenSSL
`RAND_bytes` call in `packages/sc-crypto-ffi/c/random.c` separately evidence the OS-backed route.

**Reachability:** `new surface`.

**Base observation:** Absence evidence: in the extracted base tree, compiling the RNG2
consumers fails with unknown `ScCrypto.CryptoError` and `ScCrypto.randomBytes`.
Detector-validity control: the byte-pinned SHA-256 `s4-control` passes in the same tree on
the same detector. Equivalent exposure: the base inventory and search find no equivalent
boundary.

**Expected failure where red:** Not applicable (`new surface`).

**Mock shape:** None; both consumers use unwrapped OpenSSL `RAND_bytes`.

**Paths:** `tests/contracts/ffi-random.contract.md`, `tests/contracts/s4-ffi/lakefile.lean`,
`tests/contracts/s4-ffi/NonDet.lean`, `tests/contracts/s4-ffi/Draw.lean`,
`tests/contracts/s4-ffi/Control.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash -c 'cd tests/contracts/s4-ffi && lake build s4-nondet >/dev/null && lake build s4-draw >/dev/null && lake exe s4-nondet && a=$(lake exe s4-draw) && b=$(lake exe s4-draw) && [ ${#a} -eq 64 ] && [ ${#b} -eq 64 ] && [ "$a" != "$b" ] && printf "PASS rng-processes-distinct\n"'
```

### RNG3 — Zero length succeeds even when entropy is unavailable

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over `ScCrypto.randomBytes` and
`ScCrypto.CryptoError`.

**Given:** `s4-zero` links `wrap_fail.c` with `-Wl,--wrap=RAND_bytes`, so the entropy call
returns OpenSSL failure. The program requests zero bytes, then one byte.

**When:** The consumer runs `s4-zero`.

**Then:** The zero-length request returns `.ok` with an empty byte array and prints
`PASS rng-zero-empty`. The one-byte request in the same process returns exactly
`.error .entropyUnavailable` and prints `PASS rng-zero-wrap-active`. The process exits 0
with `s4-zero: all cases passed`. A mismatch prints `FAIL <name>` and exits 1.

**Why:** An empty request should not depend on a working entropy source.

**Reachability:** `new surface`.

**Base observation:** Absence evidence: in the extracted base tree, `s4-zero` fails to
compile with unknown `ScCrypto.CryptoError` and `ScCrypto.randomBytes`. Detector-validity
control: the byte-pinned SHA-256 `s4-control` passes in the same tree on the same detector.
Equivalent exposure: the base inventory and search find no equivalent boundary.

**Expected failure where red:** Not applicable (`new surface`).

**Mock shape:** Fixture-only link-time `-Wl,--wrap=RAND_bytes`; `wrap_fail.c` returns `0`.

**Paths:** `tests/contracts/ffi-random.contract.md`, `tests/contracts/s4-ffi/lakefile.lean`,
`tests/contracts/s4-ffi/Zero.lean`, `tests/contracts/s4-ffi/wrap_fail.c`,
`tests/contracts/s4-ffi/Control.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash -c 'cd tests/contracts/s4-ffi && lake build s4-zero >/dev/null && lake exe s4-zero'
```

### RNG4 — OpenSSL bytes pass through unchanged and entropy failure is typed

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over `ScCrypto.randomBytes`,
`ScCrypto.CryptoError`, and `ScCrypto.hexLower`.

**Given:** Both consumers link with `-Wl,--wrap=RAND_bytes`. For `s4-wrap-sentinel`,
`wrap_sentinel.c` fills byte `i` with `(i * 7 + 0x3c) & 0xff` and returns success;
that consumer requests 16 and 32 bytes. For `s4-entropy`, `wrap_fail.c` returns failure
without writing bytes; that consumer requests `1`, `16`, `32`, and `64` bytes.

**When:** The consumer runs the check that invokes `s4-wrap-sentinel` and then `s4-entropy`.

**Then:** The sentinel consumer returns `.ok` arrays of the requested sizes and verifies the
exact hex for each request:

- 16 bytes: `3c434a51585f666d747b828990979ea5`
- 32 bytes: `3c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e15`

It exits 0 with `PASS rng-wrap-sentinel-16`, `PASS rng-wrap-sentinel-32`, and
`s4-wrap-sentinel: all cases passed`. The failure consumer returns exactly
`.error .entropyUnavailable` for each request and exits 0 with `PASS rng-entropy-1`,
`PASS rng-entropy-16`, `PASS rng-entropy-32`, `PASS rng-entropy-64`, and
`s4-entropy: all cases passed`. A mismatch prints `FAIL <name>` and exits 1.

**Why:** The sentinel bytes show that the consumer receives `RAND_bytes` output unmodified
through the wrapped link. If OpenSSL cannot provide random bytes, the consumer must get the
typed error, not a fallback stream.

**Reachability:** `new surface`.

**Base observation:** Absence evidence: in the extracted base tree, compiling the RNG4
consumers fails with unknown `ScCrypto.CryptoError` and `ScCrypto.randomBytes`.
Detector-validity control: the byte-pinned SHA-256 `s4-control` passes in the same tree on
the same detector. Equivalent exposure: the base inventory and search find no equivalent
boundary.

**Expected failure where red:** Not applicable (`new surface`).

**Mock shape:** Fixture-only link-time `-Wl,--wrap=RAND_bytes`; `wrap_fail.c` returns `0`
and `wrap_sentinel.c` writes the deterministic pattern and returns `1`. `s4-wrap-sentinel`
checks that the link-time wrap is active.

**Paths:** `tests/contracts/ffi-random.contract.md`, `tests/contracts/s4-ffi/lakefile.lean`,
`tests/contracts/s4-ffi/WrapSentinel.lean`, `tests/contracts/s4-ffi/Entropy.lean`,
`tests/contracts/s4-ffi/wrap_sentinel.c`, `tests/contracts/s4-ffi/wrap_fail.c`,
`tests/contracts/s4-ffi/Control.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash -c 'cd tests/contracts/s4-ffi && lake build s4-wrap-sentinel >/dev/null && lake exe s4-wrap-sentinel && lake build s4-entropy >/dev/null && lake exe s4-entropy'
```

### RNG5 — Requests above OpenSSL's length limit are rejected before allocation

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over `ScCrypto.randomBytes` and
`ScCrypto.CryptoError`.

**Given:** The unwrapped `s4-overlimit` consumer requests `2147483648` (`INT_MAX + 1`)
and `4294967296` (`2^32`), without creating a large buffer itself.

**When:** The consumer runs `s4-overlimit`.

**Then:** Both calls return exactly `.error .invalidOutputLength`, without allocating a
2 GiB result, and the process exits 0 with `PASS rng-over-intmax`, `PASS rng-over-uint32`,
and `s4-overlimit: all cases passed`. A mismatch prints `FAIL <name>` and exits 1.

**Why:** OpenSSL takes an `int` length. The consumer must get a typed refusal before allocation
or narrowing, including when conversion to `UInt32` would wrap the request to zero.

**Reachability:** `new surface`.

**Base observation:** Absence evidence: in the extracted base tree, `s4-overlimit` fails to
compile with unknown `ScCrypto.CryptoError` and `ScCrypto.randomBytes`. Detector-validity
control: the byte-pinned SHA-256 `s4-control` passes in the same tree on the same detector.
Equivalent exposure: the base inventory and search find no equivalent boundary.

**Expected failure where red:** Not applicable (`new surface`).

**Mock shape:** None; the consumer is linked without a wrap.

**Paths:** `tests/contracts/ffi-random.contract.md`, `tests/contracts/s4-ffi/lakefile.lean`,
`tests/contracts/s4-ffi/OverLimit.lean`, `tests/contracts/s4-ffi/Control.lean`.

**Focused command:**

```bash
nix develop path:$PWD -c bash -c 'cd tests/contracts/s4-ffi && lake build s4-overlimit >/dev/null && lake exe s4-overlimit'
```
