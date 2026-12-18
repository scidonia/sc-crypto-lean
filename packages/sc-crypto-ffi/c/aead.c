/*
  OpenSSL EVP AEAD bridge for `sc-crypto-ffi`: AES-128-GCM, AES-256-GCM, and
  ChaCha20-Poly1305 with a 12-byte nonce and a 16-byte tag.

  The Lean wrapper validates key, nonce, ciphertext, and OpenSSL `int` length limits up
  front; this bridge only maps a cipher code to its EVP cipher and performs the seal or
  open. Seal returns ciphertext || tag. Open returns `some plaintext` only after the tag
  verifies and `none` on authentication failure; it never returns the decrypted prefix on
  a bad tag. OpenSSL contexts are freed on every path. Expected authentication failure is
  reported as `none`; unexpected internal OpenSSL failures panic, as `sc_crypto_sha256`
  does.
*/

#include <lean/lean.h>
#include <openssl/evp.h>
#include <limits.h>
#include <string.h>

#define SC_CRYPTO_AEAD_NONCE_LEN 12
#define SC_CRYPTO_AEAD_TAG_LEN 16

static const EVP_CIPHER *sc_crypto_aead_cipher(uint8_t code) {
  switch (code) {
    case 0:
      return EVP_aes_128_gcm();
    case 1:
      return EVP_aes_256_gcm();
    case 2:
      return EVP_chacha20_poly1305();
    default:
      lean_internal_panic("sc_crypto_aead: unknown algorithm code");
  }
}

static int sc_crypto_aead_fits_int(size_t length) {
  return length <= (size_t)INT_MAX;
}

static EVP_CIPHER_CTX *sc_crypto_aead_init(uint8_t code, int encrypt,
                                           const unsigned char *key,
                                           const unsigned char *nonce) {
  const EVP_CIPHER *cipher = sc_crypto_aead_cipher(code);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    lean_internal_panic("sc_crypto_aead: EVP_CIPHER_CTX_new failed");
  }
  if (EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, encrypt) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aead: EVP_CipherInit_ex cipher setup failed");
  }
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                          SC_CRYPTO_AEAD_NONCE_LEN, NULL) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aead: EVP_CTRL_AEAD_SET_IVLEN failed");
  }
  if (EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, encrypt) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aead: EVP_CipherInit_ex key/iv setup failed");
  }
  return ctx;
}

static void sc_crypto_aead_aad(EVP_CIPHER_CTX *ctx, int encrypt,
                               const unsigned char *aad, size_t aad_len) {
  if (aad_len == 0) {
    return;
  }
  int out_len = 0;
  int rc = encrypt ? EVP_EncryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len)
                   : EVP_DecryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len);
  if (rc != 1 || (size_t)out_len != aad_len) {
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aead: AAD update failed");
  }
}

LEAN_EXPORT lean_object *sc_crypto_aead_seal(uint8_t code, lean_object *key,
                                             lean_object *nonce, lean_object *aad,
                                             lean_object *plaintext) {
  size_t aad_len = lean_sarray_size(aad);
  size_t pt_len = lean_sarray_size(plaintext);
  if (!sc_crypto_aead_fits_int(aad_len) || !sc_crypto_aead_fits_int(pt_len)) {
    lean_internal_panic("sc_crypto_aead_seal: input exceeds OpenSSL length limit");
  }
  EVP_CIPHER_CTX *ctx = sc_crypto_aead_init(
      code, 1, lean_sarray_cptr(key), lean_sarray_cptr(nonce));
  sc_crypto_aead_aad(ctx, 1, lean_sarray_cptr(aad), aad_len);
  lean_object *out =
      lean_alloc_sarray(1, pt_len + SC_CRYPTO_AEAD_TAG_LEN,
                        pt_len + SC_CRYPTO_AEAD_TAG_LEN);
  unsigned char *out_ptr = lean_sarray_cptr(out);
  if (pt_len > 0) {
    int update_len = 0;
    if (EVP_EncryptUpdate(ctx, out_ptr, &update_len, lean_sarray_cptr(plaintext),
                          (int)pt_len) != 1 ||
        (size_t)update_len != pt_len) {
      lean_dec(out);
      EVP_CIPHER_CTX_free(ctx);
      lean_internal_panic("sc_crypto_aead_seal: encrypt update failed");
    }
  }
  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx, out_ptr + pt_len, &final_len) != 1 ||
      final_len != 0) {
    lean_dec(out);
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aead_seal: encrypt final failed");
  }
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, SC_CRYPTO_AEAD_TAG_LEN,
                          out_ptr + pt_len) != 1) {
    lean_dec(out);
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aead_seal: EVP_CTRL_AEAD_GET_TAG failed");
  }
  EVP_CIPHER_CTX_free(ctx);
  return out;
}

LEAN_EXPORT lean_object *sc_crypto_aead_open(uint8_t code, lean_object *key,
                                             lean_object *nonce, lean_object *aad,
                                             lean_object *ciphertext) {
  size_t input_len = lean_sarray_size(ciphertext);
  if (input_len < SC_CRYPTO_AEAD_TAG_LEN) {
    lean_internal_panic("sc_crypto_aead_open: ciphertext shorter than tag");
  }
  size_t ct_len = input_len - SC_CRYPTO_AEAD_TAG_LEN;
  size_t aad_len = lean_sarray_size(aad);
  if (!sc_crypto_aead_fits_int(aad_len) || !sc_crypto_aead_fits_int(ct_len)) {
    lean_internal_panic("sc_crypto_aead_open: input exceeds OpenSSL length limit");
  }
  EVP_CIPHER_CTX *ctx = sc_crypto_aead_init(
      code, 0, lean_sarray_cptr(key), lean_sarray_cptr(nonce));
  sc_crypto_aead_aad(ctx, 0, lean_sarray_cptr(aad), aad_len);
  const unsigned char *ct_ptr = lean_sarray_cptr(ciphertext);
  lean_object *out = lean_alloc_sarray(1, ct_len, ct_len);
  unsigned char *out_ptr = lean_sarray_cptr(out);
  if (ct_len > 0) {
    int update_len = 0;
    if (EVP_DecryptUpdate(ctx, out_ptr, &update_len, ct_ptr, (int)ct_len) != 1 ||
        (size_t)update_len != ct_len) {
      lean_dec(out);
      EVP_CIPHER_CTX_free(ctx);
      lean_internal_panic("sc_crypto_aead_open: decrypt update failed");
    }
  }
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, SC_CRYPTO_AEAD_TAG_LEN,
                          (void *)(ct_ptr + ct_len)) != 1) {
    lean_dec(out);
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aead_open: EVP_CTRL_AEAD_SET_TAG failed");
  }
  int final_len = 0;
  int rc = EVP_DecryptFinal_ex(ctx, out_ptr + ct_len, &final_len);
  EVP_CIPHER_CTX_free(ctx);
  if (rc == 0) {
    lean_dec(out);
    return lean_box(0);
  }
  if (rc != 1 || final_len != 0) {
    lean_dec(out);
    lean_internal_panic("sc_crypto_aead_open: decrypt final failed");
  }
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, out);
  return some;
}
