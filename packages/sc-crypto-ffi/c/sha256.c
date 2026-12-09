/*
  One OpenSSL bridge for `sc-crypto-ffi`: SHA-256 over a Lean `ByteArray`.

  The function is pure: it reads the borrowed input array, hashes it with `EVP_Digest`, and
  returns a fresh 32-byte `ByteArray`. It opens no socket, reads no clock, and keeps no state.
  A failure in OpenSSL is a runtime panic, because the public `sha256` surface has no error
  branch; allocation failure is not made to look like a digest.
*/

#include <lean/lean.h>
#include <openssl/evp.h>
#include <string.h>

LEAN_EXPORT lean_object *sc_crypto_sha256(lean_object *input) {
  size_t length = lean_sarray_size(input);
  const unsigned char *data = lean_sarray_cptr(input);
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digest_length = 0;
  if (EVP_Digest((const void *)data, length, digest, &digest_length,
                 EVP_sha256(), NULL) != 1 ||
      digest_length != 32) {
    lean_internal_panic("sc_crypto_sha256: OpenSSL EVP_Digest failed");
  }
  lean_object *out = lean_alloc_sarray(1, 32, 32);
  memcpy(lean_sarray_cptr(out), digest, 32);
  return out;
}
