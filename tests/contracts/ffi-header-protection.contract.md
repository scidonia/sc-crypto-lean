# Header-protection block primitives (AES-ECB and ChaCha20 block) in sc-crypto-ffi

### AESECB1 — FIPS-197 AES-128 and AES-256 single-block ECB vectors with padding disabled and exact 16-byte output

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.aesEcbEncryptBlock` (and
`ScCrypto.hexLower` for the observable hex).

**Given:** Three exact vectors (values hex):

1. AES-128 FIPS-197 Appendix C.1: key `000102030405060708090a0b0c0d0e0f` (16 bytes), block
   `00112233445566778899aabbccddeeff` (16 bytes), expected ciphertext
   `69c4e0d86a7b0430d8cdb78070b4c55a` (16 bytes).
2. AES-256 FIPS-197 Appendix C.3: key
   `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (32 bytes), block
   `00112233445566778899aabbccddeeff` (16 bytes), expected ciphertext
   `8ea2b7ca516745bfeafc49904b496089` (16 bytes).
3. AES-128 NIST SP 800-38A F.1.1 ECB block 1: key `2b7e151628aed2a6abf7158809cf4f3c` (16 bytes),
   block `6bc1bee22e409f96e93d7e117393172a` (16 bytes), expected ciphertext
   `3ad77bb40d7a3660a89ecaf32466ef97` (16 bytes).

**When:** The ffi consumer runs executable `s3-aes-ecb`, which calls
`ScCrypto.aesEcbEncryptBlock key block` for each vector and formats the returned bytes with
`ScCrypto.hexLower`.

**Then:** Each call returns `.ok bytes` with `bytes.size == 16` and bytes whose
`ScCrypto.hexLower` equals the exact expected ciphertext hex above (exactly 16 bytes shows
padding is disabled; a padded encryption would return 32 bytes or different bytes). The process
exits 0 and prints `PASS aes-ecb-fips197-c1`, `PASS aes-ecb-fips197-c3`, and
`PASS aes-ecb-sp800-38a-f1-1`; any mismatch prints `FAIL <name>` and exits 1.

**Why:** Both supported AES key sizes must encrypt one 16-byte block with padding disabled and
return exactly 16 bytes matching the published FIPS-197 and NIST vectors.

### CHACHA1 — RFC 8439 §2.3.2 ChaCha20 block at counter 1 with a 12-byte nonce

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.chacha20Block` (and
`ScCrypto.hexLower` for the observable hex).

**Given:** The RFC 8439 §2.3.2 vector: key
`000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (32 bytes), nonce
`000000090000004a00000000` (12 bytes), `UInt32` counter `1`; expected 64-byte block
`10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e`.

**When:** The ffi consumer runs executable `s3-chacha-vector`, which calls
`ScCrypto.chacha20Block key nonce 1` and formats the returned bytes with `ScCrypto.hexLower`.

**Then:** The call returns `.ok bytes` with `bytes.size == 64` and bytes whose `ScCrypto.hexLower`
equals the exact expected 64-byte block hex above. The process exits 0 and prints
`PASS chacha20-block-rfc8439-2-3-2`; any mismatch prints
`FAIL chacha20-block-rfc8439-2-3-2` and exits 1.

**Why:** The 64-byte RFC 8439 §2.3 block function must match the published counter-1 vector for a
32-byte key and 12-byte nonce and return exactly 64 bytes.

### CHACHA2 — counter little-endian byte order and 12-byte nonce mapping

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.chacha20Block` (and
`ScCrypto.hexLower` for the observable hex).

**Given:** The RFC 8439 key
`000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (32 bytes) and a 12-byte
nonce `0102030405060708090a0b0c` containing distinct bytes at every position, with:

1. counter `0`: expected 64-byte block
   `71697600d3c41324afe44434cbf070329c35514249afdbdaf9cd22e5a71990ef8b7287920f85b9a2bf8b438aabe9a170afe0aa8efca43d84e9de8d96c44cef41`.
2. counter `16909060` (`0x01020304`, so the little-endian counter bytes are `04 03 02 01`):
   expected 64-byte block
   `66f9a04b2b808dc2f97571e04aa7beb74b36de19a741fbb360abdbdb938a874d4dac73fad6b03fd3bc24c1d99b5a149dcb62654dd6a4e704a013e6803f1a3f5b`.

**When:** The ffi consumer runs executable `s3-chacha-mapping`, which calls
`ScCrypto.chacha20Block key nonce 0` and `ScCrypto.chacha20Block key nonce 16909060` and formats
each returned byte sequence with `ScCrypto.hexLower`.

**Then:** Each call returns `.ok bytes` with `bytes.size == 64` and exact hex equal to the expected
block for its counter; the two outputs differ. The process exits 0 and prints
`PASS chacha20-block-counter0-nonce-map` and `PASS chacha20-block-counter-le32-nonce-map`; any
mismatch prints `FAIL <name>` and exits 1.

**Why:** The caller-supplied `UInt32` counter must be placed as the little-endian 32-bit state
word and the 12-byte nonce in its exact byte positions; big-endian encoding, reversed nonce bytes,
or swapped counter/nonce positions would produce different blocks.

### AESERR1 — AES-ECB typed invalidKeyLength/invalidBlockLength validation and key-before-block precedence

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.aesEcbEncryptBlock` and
`ScCrypto.CryptoError`.

**Given:** A valid 16-byte key and valid 32-byte key, a valid 16-byte block, wrong key lengths 0,
15, 17, 31, and 33 bytes, wrong block lengths 0, 15, 17, and 32 bytes, and combined wrong
key/wrong block inputs.

**When:** The ffi consumer runs executable `s3-aes-errors` and calls:

(a) `ScCrypto.aesEcbEncryptBlock` with each wrong key length and a valid 16-byte block;
(b) `ScCrypto.aesEcbEncryptBlock` with a valid 16-byte key and a valid 32-byte key and each wrong
    block length;
(c) precedence calls with a wrong key length and wrong block length together (key length 15 with
    block length 17, and key length 33 with block length 0).

**Then:** Every wrong key-length call returns exactly `.error .invalidKeyLength`; every wrong
block-length call (with valid 16- or 32-byte key) returns exactly `.error .invalidBlockLength`;
every combined wrong-key/wrong-block call returns exactly `.error .invalidKeyLength` (key checked
before block); no rejected call returns `.ok`. The process exits 0 printing
`PASS aes-ecb-key-lengths`, `PASS aes-ecb-block-lengths`, and
`PASS aes-ecb-precedence-key-before-block`; any other result prints `FAIL <name>` and exits 1.

**Why:** Callers get typed length errors for wrong AES key and block sizes, validation refuses bad
lengths up front rather than passing them to the bridge, and key length is reported first when
both are wrong.

### CHAERR1 — ChaCha20 block typed invalidKeyLength/invalidNonceLength validation and key-before-nonce precedence

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.chacha20Block` and
`ScCrypto.CryptoError`.

**Given:** A valid 32-byte key, a valid 12-byte nonce, wrong key lengths 0, 15, 16, 31, and 33
bytes, wrong nonce lengths 0, 11, 13, and 16 bytes, and combined wrong key/wrong nonce inputs.

**When:** The ffi consumer runs executable `s3-chacha-errors` and calls:

(a) `ScCrypto.chacha20Block` with each wrong key length, a valid 12-byte nonce, and counter 1;
(b) `ScCrypto.chacha20Block` with a valid 32-byte key, each wrong nonce length, and counter 1;
(c) precedence calls with wrong key length and wrong nonce length together (key length 16 with
    nonce length 11, and key length 33 with nonce length 0).

**Then:** Every wrong key-length call returns exactly `.error .invalidKeyLength`; every wrong
nonce-length call (with valid 32-byte key) returns exactly `.error .invalidNonceLength`; every
combined wrong-key/wrong-nonce call returns exactly `.error .invalidKeyLength` (key checked before
nonce); no rejected call returns `.ok`. The process exits 0 printing
`PASS chacha20-block-key-lengths`, `PASS chacha20-block-nonce-lengths`, and
`PASS chacha20-block-precedence-key-before-nonce`; any other result prints `FAIL <name>` and exits
1.

**Why:** Callers get typed length errors for wrong ChaCha20 key and nonce sizes, validation
refuses bad lengths up front rather than passing them to the bridge, and key length is reported
first when both are wrong.

### HPSURF1 — low-level header-protection surface exposes the two block primitives with exact signatures and no headerMask API

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer build/run over public `ScCrypto` declarations and an attempted
reference to `ScCrypto.headerMask`.

**Given:** A Lake fixture package with:

- `Surface.lean`, which ascribes the exact public signatures
  `ByteArray → ByteArray → Except ScCrypto.CryptoError ByteArray` to
  `ScCrypto.aesEcbEncryptBlock` and
  `ByteArray → ByteArray → UInt32 → Except ScCrypto.CryptoError ByteArray` to
  `ScCrypto.chacha20Block` (pinning that no extra QUIC sample-offset/index parameter is added),
  calls both with a valid fixed key/block/nonce/counter, and checks the returned `.ok` sizes are
  16 and 64 bytes;
- `NoHeaderMask.lean`, containing `#check ScCrypto.headerMask` and a `main`;
- `Control.lean` (the `s3-control` detector-validity consumer);
- `check.sh`, which builds and runs `s3-control`, builds and runs `s3-surface`, then attempts to
  build `s3-refuse-headermask`.

**When:** The ffi consumer runs `bash tests/contracts/s3-ffi/check.sh` from the repository root.

**Then:** `s3-control` builds and executes printing
`PASS s3-control ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`;
`s3-surface` builds and exits 0 printing `PASS header-protection-surface`; building
`s3-refuse-headermask` exits nonzero with a compiler diagnostic binding `headerMask` to unknown
identifier/unknown constant/unresolved on the same line; and `check.sh` exits 0 printing
`PASS s3-refuse-headermask rejected headerMask`. If `s3-refuse-headermask` compiles, if its
diagnostic does not name `headerMask` as unknown/unresolved, or if `s3-surface` fails to
typecheck its exact signatures or run, `check.sh` exits 1.

**Why:** The library stays low-level header-protection primitives — the new public surface has
exactly the two block entry points with their block/nonce/counter signatures and adds no
`headerMask` convenience or baked-in QUIC offsets, which remain the consumer's job.
