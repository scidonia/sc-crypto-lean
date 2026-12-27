/*
  OpenSSL EVP RSA-SHA256 PKCS#1 v1.5 signing bridge for `sc-crypto-ffi`.

  The public Lean wrapper passes the PEM private key as UTF-8 bytes and the message as raw
  bytes. This bridge parses the PEM key in memory with a non-prompting password callback,
  refuses any non-RSA key (including RSA-PSS and EC keys), selects RSA PKCS#1 v1.5 padding
  with SHA-256, and returns the raw signature bytes. Malformed or encrypted PEM, an
  unsupported key, and OpenSSL signing failures are returned as typed result constructors
  rather than panics, so caller input cannot abort the process. No temporary file,
  subprocess, or password prompt is used. OpenSSL objects are freed on every path.
*/

#include <lean/lean.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <limits.h>
#include <string.h>

#define SC_CRYPTO_RSA_INVALID_PEM 1
#define SC_CRYPTO_RSA_UNSUPPORTED_KEY 2
#define SC_CRYPTO_RSA_SIGN_FAILED 3

static int sc_crypto_rsa_no_password(char *buf, int size, int rwflag,
                                     void *userdata) {
  (void)buf;
  (void)size;
  (void)rwflag;
  (void)userdata;
  return 0;
}

LEAN_EXPORT lean_object *sc_crypto_rsa_sign_pkcs1v15_sha256(lean_object *pem,
                                                            lean_object *message) {
  size_t pem_len = lean_sarray_size(pem);
  if (pem_len == 0 || pem_len > (size_t)INT_MAX) {
    return lean_box(SC_CRYPTO_RSA_INVALID_PEM);
  }
  BIO *bio = BIO_new_mem_buf(lean_sarray_cptr(pem), (int)pem_len);
  if (bio == NULL) {
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_INVALID_PEM);
  }
  EVP_PKEY *pkey =
      PEM_read_bio_PrivateKey(bio, NULL, sc_crypto_rsa_no_password, NULL);
  BIO_free(bio);
  if (pkey == NULL) {
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_INVALID_PEM);
  }
  if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_UNSUPPORTED_KEY);
  }
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx == NULL) {
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_SIGN_FAILED);
  }
  EVP_PKEY_CTX *pctx = NULL;
  if (EVP_DigestSignInit(ctx, &pctx, EVP_sha256(), NULL, pkey) != 1 ||
      pctx == NULL ||
      EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) <= 0) {
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_SIGN_FAILED);
  }
  size_t msg_len = lean_sarray_size(message);
  if (msg_len > 0 &&
      EVP_DigestSignUpdate(ctx, lean_sarray_cptr(message), msg_len) != 1) {
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_SIGN_FAILED);
  }
  int pkey_size = EVP_PKEY_get_size(pkey);
  if (pkey_size <= 0) {
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_SIGN_FAILED);
  }
  lean_object *out =
      lean_alloc_sarray(1, (size_t)pkey_size, (size_t)pkey_size);
  unsigned char *out_ptr = lean_sarray_cptr(out);
  size_t sig_len = (size_t)pkey_size;
  int rc = EVP_DigestSignFinal(ctx, out_ptr, &sig_len);
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  if (rc != 1 || sig_len > (size_t)pkey_size) {
    lean_dec(out);
    ERR_clear_error();
    return lean_box(SC_CRYPTO_RSA_SIGN_FAILED);
  }
  if (sig_len != (size_t)pkey_size) {
    lean_object *trimmed = lean_alloc_sarray(1, sig_len, sig_len);
    memcpy(lean_sarray_cptr(trimmed), out_ptr, sig_len);
    lean_dec(out);
    out = trimmed;
  }
  lean_object *ok = lean_alloc_ctor(0, 1, 0);
  lean_ctor_set(ok, 0, out);
  return ok;
}
