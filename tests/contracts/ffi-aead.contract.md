# AEAD (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) in sc-crypto-ffi

### AEAD1 — NIST AES-GCM and RFC 8439 ChaCha20-Poly1305 seal/open vectors

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.AeadAlgorithm`,
`ScCrypto.aeadSeal`, and `ScCrypto.aeadOpen`.

**Given:** Seven exact vectors (all values hex; `seal` expectation is ciphertext followed by the
16-byte tag):

1. AES-128-GCM NIST GCM test case 1: key `00000000000000000000000000000000` (16 bytes), nonce
   `000000000000000000000000`, AAD empty, plaintext empty. Seal expected
   `58e2fccefa7e3061367f1d57a4e7455a` (16-byte tag only).
2. AES-128-GCM NIST GCM test case 2: key `00000000000000000000000000000000`, nonce
   `000000000000000000000000`, AAD empty, plaintext `00000000000000000000000000000000`
   (16 bytes). Seal expected
   `0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf`.
3. AES-128-GCM NIST GCM test case 4: key `feffe9928665731c6d6a8f9467308308`, nonce
   `cafebabefacedbaddecaf888`, AAD `feedfacedeadbeeffeedfacedeadbeefabaddad2` (20 bytes),
   plaintext
   `d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39`
   (60 bytes). Seal expected
   `42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47`
   (76 bytes).
4. AES-256-GCM NIST GCM test case 13: key
   `0000000000000000000000000000000000000000000000000000000000000000` (32 bytes), nonce
   `000000000000000000000000`, AAD empty, plaintext empty. Seal expected
   `530f8afbc74536b9a963b4f1c4cb738b` (16-byte tag only).
5. AES-256-GCM NIST GCM test case 16: key
   `feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308`, nonce
   `cafebabefacedbaddecaf888`, AAD `feedfacedeadbeeffeedfacedeadbeefabaddad2`, plaintext the
   same 60-byte plaintext as case 3. Seal expected
   `522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b`
   (76 bytes).
6. ChaCha20-Poly1305 RFC 8439 §2.8.2: key
   `808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f`, nonce
   `070000004041424344454647`, AAD `50515253c0c1c2c3c4c5c6c7`, plaintext the ASCII string
   `Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.`
   (114 bytes, hex
   `4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e`).
   Seal expected
   `d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691`
   (130 bytes).
7. ChaCha20-Poly1305 empty plaintext/AAD vector: key
   `808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f`, nonce
   `070000004041424344454647`, AAD empty, plaintext empty. Seal expected
   `a0784d7a4716f3feb4f64e7f4b39bf04` (16-byte tag only).

**When:** The ffi consumer runs executable `s2-vectors`, which calls
`ScCrypto.aeadSeal alg key nonce aad plaintext` and then
`ScCrypto.aeadOpen alg key nonce aad sealed` for each vector.

**Then:** For each vector, seal returns `.ok` bytes of exactly the expected length whose
`ScCrypto.hexLower` equals the exact expected seal hex above (ciphertext followed by the
16-byte tag), and open of those sealed bytes returns `.ok` bytes whose size and bytes equal the
original plaintext (empty for cases 1, 4, and 7). The process exits 0 and prints one PASS line
per vector: `PASS aead-aes128gcm-nist-tc1`, `PASS aead-aes128gcm-nist-tc2`,
`PASS aead-aes128gcm-nist-tc4`, `PASS aead-aes256gcm-nist-tc13`,
`PASS aead-aes256gcm-nist-tc16`, `PASS aead-chacha20poly1305-rfc8439-2-8-2`, and
`PASS aead-chacha20poly1305-empty`. Any mismatch prints `FAIL <name>` and exits 1.

**Why:** The seal output bytes, 16-byte appended tag, fixed 12-byte nonce, AAD handling, empty
plaintext/AAD handling, and open recovery must match the published NIST AES-GCM and RFC 8439
ChaCha20-Poly1305 vectors across all three supported algorithms.

### AEAD2 — round-trip across algorithms, AAD, and plaintext lengths with appended 16-byte tag

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.AeadAlgorithm`,
`ScCrypto.aeadSeal`, and `ScCrypto.aeadOpen`.

**Given:** For each of `ScCrypto.AeadAlgorithm.aes128Gcm`, `aes256Gcm`, and
`chacha20Poly1305`, a valid fixed key (16 bytes for `aes128Gcm`, 32 bytes for `aes256Gcm` and
`chacha20Poly1305`), a fixed 12-byte nonce, a fixed non-empty AAD
`aabbccddeeff00112233445566778899aabbccdd` (20 bytes), and deterministic plaintexts of lengths
0, 1, 15, 16, 17, and 64 bytes.

**When:** The ffi consumer runs executable `s2-roundtrip`. For every algorithm, plaintext
length, and AAD choice (empty AAD and the fixed non-empty AAD), it calls
`ScCrypto.aeadSeal alg key nonce aad plaintext`, then calls
`ScCrypto.aeadOpen alg key nonce aad sealed` on the returned bytes.

**Then:** For every combination the seal result is `.ok sealed` with
`sealed.size == plaintext.size + 16` (the tag is appended, including for empty plaintext), and
the open result is `.ok recovered` with `recovered.size == plaintext.size` and bytes equal to the
original plaintext (including `.ok` empty bytes for empty plaintext). The process exits 0 and
prints `PASS aead-roundtrip-aes128gcm`, `PASS aead-roundtrip-aes256gcm`, and
`PASS aead-roundtrip-chacha20poly1305`; any mismatch prints `FAIL <name>` and exits 1.

**Why:** Consumers need seal/open round-trips over edge lengths and both empty and non-empty
AAD across all three algorithms, with an exact 16-byte tag appended to the ciphertext.

### AEAD3 — bad tag, tampered ciphertext/AAD, or wrong key/nonce values fail authentication

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.AeadAlgorithm`,
`ScCrypto.aeadSeal`, and `ScCrypto.aeadOpen`.

**Given:** For each of `aes128Gcm`, `aes256Gcm`, and `chacha20Poly1305`, a valid key, fixed
12-byte nonce, fixed non-empty AAD, and a non-empty plaintext. The consumer first seals to
produce valid ciphertext||tag bytes.

**When:** The ffi consumer runs executable `s2-reject` and, for each algorithm, calls
`ScCrypto.aeadOpen` on:

(a) the valid sealed bytes with the last tag byte flipped;
(b) the valid sealed bytes with a ciphertext byte flipped;
(c) the valid sealed bytes with the non-empty AAD's first byte flipped;
(d) the valid sealed bytes with a valid-length key whose first byte is flipped;
(e) the valid sealed bytes with a valid-length nonce whose first byte is flipped;
(f) a sealed empty-plaintext/empty-AAD tag-only ciphertext with a tag byte flipped.

**Then:** Every call returns exactly `.error .authenticationFailed`; no call returns `.ok`
(neither a partial plaintext nor empty bytes) and no call returns a different error
constructor. The process exits 0 printing, for `<alg>` in `aes128gcm`, `aes256gcm`,
`chacha20poly1305`, exactly: `PASS aead-authfail-<alg>-bad-tag`,
`PASS aead-authfail-<alg>-tampered-ciphertext`, `PASS aead-authfail-<alg>-tampered-aad`,
`PASS aead-authfail-<alg>-wrong-key`, `PASS aead-authfail-<alg>-wrong-nonce`, and
`PASS aead-authfail-<alg>-empty-pt-bad-tag`. Any other result prints `FAIL <name>` and exits 1.

**Why:** Authenticated decryption must reject a bad tag, tampered ciphertext, tampered
associated data, and correct-length wrong key or nonce values as `authenticationFailed`, never
returning plaintext or an empty success.

### AEAD4 — typed key, nonce, and ciphertext length validation and validation precedence

**Actor:** An external consumer linked against `sc-crypto-ffi`.

**Boundary:** Compiled consumer process output over public `ScCrypto.AeadAlgorithm`,
`ScCrypto.aeadSeal`, and `ScCrypto.aeadOpen`.

**Given:** For each of `aes128Gcm`, `aes256Gcm`, and `chacha20Poly1305`, the algorithm's
required key length (16 bytes for `aes128Gcm`, 32 bytes for `aes256Gcm` and
`chacha20Poly1305`), a valid key, fixed 12-byte nonce, non-empty AAD, and a valid tag-only
encryption of empty plaintext with empty AAD.

**When:** The ffi consumer runs executable `s2-lengths` and, for each algorithm, calls:

(a) `aeadSeal` with wrong key lengths both below and above the required length (`required - 1`,
`required + 1`, and 0) and `aeadOpen` with the same wrong key lengths and a 16-byte ciphertext;
(b) `aeadSeal` and `aeadOpen` with valid key and nonce lengths 0, 11, 13, and 16 (nonce not
12 bytes) and a 16-byte ciphertext for open;
(c) `aeadOpen` with valid key and nonce and ciphertext sizes 0, 1, and 15 bytes;
(d) `aeadOpen` with valid key and nonce and the valid 16-byte tag-only ciphertext of empty
plaintext, expecting `.ok` empty bytes;
(e) precedence calls: `aeadSeal` with wrong key length and wrong nonce length (expect
`invalidKeyLength`), `aeadOpen` with wrong key length and 0-byte ciphertext (expect
`invalidKeyLength`), and `aeadOpen` with valid key, wrong nonce length, and 0-byte ciphertext
(expect `invalidNonceLength`).

**Then:** Each wrong key-length call returns exactly `.error .invalidKeyLength`; each wrong
nonce-length call (with valid key) returns exactly `.error .invalidNonceLength`; each
ciphertext length below 16 (with valid key and nonce) returns exactly
`.error .invalidCiphertextLength`; the valid 16-byte tag-only ciphertext returns `.ok` empty
bytes; and the precedence calls return the named first-check errors
`invalidKeyLength`/`invalidNonceLength` in the stated order. No rejected call returns `.ok`. The
process exits 0 printing, for `<alg>` in `aes128gcm`, `aes256gcm`, `chacha20poly1305`:
`PASS aead-lengths-<alg>-seal-key`, `PASS aead-lengths-<alg>-open-key`,
`PASS aead-lengths-<alg>-seal-nonce`, `PASS aead-lengths-<alg>-open-nonce`,
`PASS aead-lengths-<alg>-short-ciphertext`, `PASS aead-lengths-<alg>-tag-only-empty`,
`PASS aead-lengths-<alg>-precedence-key`, and `PASS aead-lengths-<alg>-precedence-nonce`. Any
other result prints `FAIL <name>` and exits 1.

**Why:** Callers get typed length-validation errors for wrong key, wrong nonce, and short
ciphertext on both seal and open, the 16-byte tag-only boundary is accepted, and validation
reports the first failing length check rather than passing bad lengths to the bridge.
