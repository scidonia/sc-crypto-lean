/*
  OpenSSL `RAND_bytes` bridge for `sc-crypto-ffi`: draws OS-backed random bytes.

  The Lean wrapper validates the requested length (zero returns empty without crossing
  this bridge; over-`INT_MAX` returns `invalidOutputLength` up front). This bridge
  allocates the result ByteArray, fills it directly from `RAND_bytes`, and returns
  `none` when `RAND_bytes` returns anything other than 1 so the wrapper maps entropy
  failure to `entropyUnavailable`. It never falls back to a deterministic generator or
  `/dev/urandom`. Allocation failure panics loudly via the Lean runtime, and an
  out-of-range length reaching this bridge is an internal invariant violation and panics.
*/

#include <lean/lean.h>
#include <openssl/rand.h>
#include <limits.h>
#include <stdint.h>

LEAN_EXPORT lean_object *sc_crypto_random_bytes(uint32_t length) {
  if (length > (uint32_t)INT_MAX) {
    lean_internal_panic(
        "sc_crypto_random_bytes: length exceeds OpenSSL int limit");
  }
  if (length == 0) {
    lean_object *empty = lean_alloc_sarray(1, 0, 0);
    lean_object *some = lean_alloc_ctor(1, 1, 0);
    lean_ctor_set(some, 0, empty);
    return lean_io_result_mk_ok(some);
  }
  lean_object *out = lean_alloc_sarray(1, length, length);
  unsigned char *out_ptr = lean_sarray_cptr(out);
  int rc = RAND_bytes(out_ptr, (int)length);
  if (rc != 1) {
    lean_dec(out);
    return lean_io_result_mk_ok(lean_box(0));
  }
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, out);
  return lean_io_result_mk_ok(some);
}
