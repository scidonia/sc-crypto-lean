/*
  OpenSSL EVP header-protection bridge for `sc-crypto-ffi`: one AES-ECB block over
  AES-128 or AES-256, and the 64-byte RFC 8439 section 2.3 ChaCha20 block at a
  caller-supplied 32-bit counter.

  The Lean wrapper validates key, block, and nonce lengths up front. AES-ECB disables
  padding and encrypts exactly one 16-byte block. The ChaCha20 block encrypts 64 zero
  bytes with `EVP_chacha20` under the 16-byte IV `LE32(counter) || nonce`. These are
  low-level primitives: no QUIC sample offset or header-mask logic lives here. OpenSSL
  contexts are freed on every path; unexpected internal OpenSSL failures panic, as
  `sc_crypto_sha256` does.
*/

#include <lean/lean.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <string.h>

#define SC_CRYPTO_AES_BLOCK_LEN 16
#define SC_CRYPTO_CHACHA20_BLOCK_LEN 64
#define SC_CRYPTO_CHACHA20_IV_LEN 16

LEAN_EXPORT lean_object *sc_crypto_aes_ecb_encrypt_block(lean_object *key,
                                                         lean_object *block) {
  size_t key_len = lean_sarray_size(key);
  const EVP_CIPHER *cipher;
  if (key_len == 16) {
    cipher = EVP_aes_128_ecb();
  } else if (key_len == 32) {
    cipher = EVP_aes_256_ecb();
  } else {
    lean_internal_panic(
        "sc_crypto_aes_ecb_encrypt_block: invalid key length");
  }
  if (lean_sarray_size(block) != SC_CRYPTO_AES_BLOCK_LEN) {
    lean_internal_panic("sc_crypto_aes_ecb_encrypt_block: invalid block length");
  }
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    lean_internal_panic(
        "sc_crypto_aes_ecb_encrypt_block: EVP_CIPHER_CTX_new failed");
  }
  if (EVP_EncryptInit_ex(ctx, cipher, NULL, lean_sarray_cptr(key), NULL) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic(
        "sc_crypto_aes_ecb_encrypt_block: EVP_EncryptInit_ex failed");
  }
  if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_aes_ecb_encrypt_block: "
                        "EVP_CIPHER_CTX_set_padding failed");
  }
  lean_object *out = lean_alloc_sarray(1, SC_CRYPTO_AES_BLOCK_LEN,
                                       SC_CRYPTO_AES_BLOCK_LEN);
  unsigned char *out_ptr = lean_sarray_cptr(out);
  int update_len = 0;
  if (EVP_EncryptUpdate(ctx, out_ptr, &update_len, lean_sarray_cptr(block),
                        SC_CRYPTO_AES_BLOCK_LEN) != 1 ||
      update_len != SC_CRYPTO_AES_BLOCK_LEN) {
    lean_dec(out);
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic(
        "sc_crypto_aes_ecb_encrypt_block: EVP_EncryptUpdate failed");
  }
  unsigned char final_buf[SC_CRYPTO_AES_BLOCK_LEN];
  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx, final_buf, &final_len) != 1 ||
      final_len != 0) {
    lean_dec(out);
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic(
        "sc_crypto_aes_ecb_encrypt_block: EVP_EncryptFinal_ex failed");
  }
  EVP_CIPHER_CTX_free(ctx);
  return out;
}

LEAN_EXPORT lean_object *sc_crypto_chacha20_block(lean_object *key,
                                                  lean_object *nonce,
                                                  uint32_t counter) {
  if (lean_sarray_size(key) != 32) {
    lean_internal_panic("sc_crypto_chacha20_block: invalid key length");
  }
  if (lean_sarray_size(nonce) != 12) {
    lean_internal_panic("sc_crypto_chacha20_block: invalid nonce length");
  }
  unsigned char iv[SC_CRYPTO_CHACHA20_IV_LEN];
  iv[0] = (unsigned char)(counter & 0xffu);
  iv[1] = (unsigned char)((counter >> 8) & 0xffu);
  iv[2] = (unsigned char)((counter >> 16) & 0xffu);
  iv[3] = (unsigned char)((counter >> 24) & 0xffu);
  memcpy(iv + 4, lean_sarray_cptr(nonce), 12);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    lean_internal_panic("sc_crypto_chacha20_block: EVP_CIPHER_CTX_new failed");
  }
  if (EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, lean_sarray_cptr(key), iv) !=
      1) {
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic(
        "sc_crypto_chacha20_block: EVP_EncryptInit_ex failed");
  }
  unsigned char zeros[SC_CRYPTO_CHACHA20_BLOCK_LEN] = {0};
  lean_object *out = lean_alloc_sarray(1, SC_CRYPTO_CHACHA20_BLOCK_LEN,
                                       SC_CRYPTO_CHACHA20_BLOCK_LEN);
  unsigned char *out_ptr = lean_sarray_cptr(out);
  int update_len = 0;
  if (EVP_EncryptUpdate(ctx, out_ptr, &update_len, zeros,
                        SC_CRYPTO_CHACHA20_BLOCK_LEN) != 1 ||
      update_len != SC_CRYPTO_CHACHA20_BLOCK_LEN) {
    lean_dec(out);
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic("sc_crypto_chacha20_block: EVP_EncryptUpdate failed");
  }
  unsigned char final_buf[16];
  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx, final_buf, &final_len) != 1 ||
      final_len != 0) {
    lean_dec(out);
    EVP_CIPHER_CTX_free(ctx);
    lean_internal_panic(
        "sc_crypto_chacha20_block: EVP_EncryptFinal_ex failed");
  }
  EVP_CIPHER_CTX_free(ctx);
  return out;
}
