/* SPDX-FileCopyrightText: © 2024 m-creations GmbH */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

#include "sesame.h"

#include <limits.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

/* Copies src into the caller's buffer and reports the length needed. */
static int sesame_emit(const void *src, size_t src_len,
                       void *dst, size_t cap, size_t *len)
{
    if (len == NULL) {
        return SESAME_E_BAD_ARG;
    }
    *len = src_len;
    if (cap < src_len) {
        return SESAME_E_SMALL_BUFFER;
    }
    if (src_len > 0) {
        if (dst == NULL || src == NULL) {
            return SESAME_E_BAD_ARG;
        }
        memcpy(dst, src, src_len);
    }
    return SESAME_OK;
}

/* An RSA key of at least SESAME_MIN_RSA_BITS, or the reason why not. */
static int sesame_check_rsa(EVP_PKEY *pkey)
{
    if (EVP_PKEY_get_base_id(pkey) != EVP_PKEY_RSA) {
        return SESAME_E_NOT_RSA;
    }
    if (EVP_PKEY_get_bits(pkey) < SESAME_MIN_RSA_BITS) {
        return SESAME_E_WEAK_KEY;
    }
    return SESAME_OK;
}

static int sesame_load_private(const char *pem, size_t pem_len,
                               EVP_PKEY **out)
{
    BIO *bio;
    EVP_PKEY *pkey;
    int rc;

    if (pem == NULL || pem_len == 0 || pem_len > INT_MAX || out == NULL) {
        return SESAME_E_BAD_ARG;
    }
    bio = BIO_new_mem_buf(pem, (int)pem_len);
    if (bio == NULL) {
        return SESAME_E_INTERNAL;
    }
    pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (pkey == NULL) {
        return SESAME_E_BAD_KEY;
    }
    rc = sesame_check_rsa(pkey);
    if (rc != SESAME_OK) {
        EVP_PKEY_free(pkey);
        return rc;
    }
    *out = pkey;
    return SESAME_OK;
}

static int sesame_load_public(const char *pem, size_t pem_len,
                              EVP_PKEY **out)
{
    BIO *bio;
    EVP_PKEY *pkey;
    int rc;

    if (pem == NULL || pem_len == 0 || pem_len > INT_MAX || out == NULL) {
        return SESAME_E_BAD_ARG;
    }
    bio = BIO_new_mem_buf(pem, (int)pem_len);
    if (bio == NULL) {
        return SESAME_E_INTERNAL;
    }
    pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (pkey == NULL) {
        return SESAME_E_BAD_KEY;
    }
    rc = sesame_check_rsa(pkey);
    if (rc != SESAME_OK) {
        EVP_PKEY_free(pkey);
        return rc;
    }
    *out = pkey;
    return SESAME_OK;
}

/* Serialise the public half of pkey to PEM and copy it out. */
static int sesame_emit_public_pem(EVP_PKEY *pkey,
                                  char *pub_pem, size_t pub_cap,
                                  size_t *pub_len)
{
    BIO *bio;
    char *data = NULL;
    long n;
    int rc;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return SESAME_E_INTERNAL;
    }
    if (PEM_write_bio_PUBKEY(bio, pkey) != 1) {
        BIO_free(bio);
        return SESAME_E_INTERNAL;
    }
    n = BIO_get_mem_data(bio, &data);
    if (n <= 0 || data == NULL) {
        BIO_free(bio);
        return SESAME_E_INTERNAL;
    }
    rc = sesame_emit(data, (size_t)n, pub_pem, pub_cap, pub_len);
    BIO_free(bio);
    return rc;
}

/* One BIGNUM parameter of an RSA key, big-endian and minimal-width. */
static int sesame_emit_bn_param(EVP_PKEY *pkey, const char *param,
                                uint8_t *dst, size_t cap, size_t *len)
{
    BIGNUM *bn = NULL;
    uint8_t *buf;
    int n;
    int rc;

    if (EVP_PKEY_get_bn_param(pkey, param, &bn) != 1 || bn == NULL) {
        return SESAME_E_INTERNAL;
    }
    n = BN_num_bytes(bn);
    if (n < 0) {
        BN_free(bn);
        return SESAME_E_INTERNAL;
    }
    buf = OPENSSL_malloc((size_t)n > 0 ? (size_t)n : 1);
    if (buf == NULL) {
        BN_free(bn);
        return SESAME_E_INTERNAL;
    }
    if (BN_bn2bin(bn, buf) != n) {
        OPENSSL_free(buf);
        BN_free(bn);
        return SESAME_E_INTERNAL;
    }
    rc = sesame_emit(buf, (size_t)n, dst, cap, len);
    OPENSSL_clear_free(buf, (size_t)n > 0 ? (size_t)n : 1);
    BN_free(bn);
    return rc;
}

/* ------------------------------------------------------------------ */
/* key generation                                                      */
/* ------------------------------------------------------------------ */

int sesame_rsa_generate(int bits,
                        char *priv_pem, size_t priv_cap, size_t *priv_len,
                        char *pub_pem, size_t pub_cap, size_t *pub_len)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    BIO *bio = NULL;
    char *data = NULL;
    long n;
    int rc;

    if (priv_len == NULL || pub_len == NULL) {
        return SESAME_E_BAD_ARG;
    }
    if (bits < SESAME_MIN_RSA_BITS) {
        return SESAME_E_WEAK_KEY;
    }

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (ctx == NULL) {
        return SESAME_E_INTERNAL;
    }
    if (EVP_PKEY_keygen_init(ctx) != 1 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) != 1 ||
        EVP_PKEY_keygen(ctx, &pkey) != 1) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return SESAME_E_INTERNAL;
    }
    EVP_PKEY_CTX_free(ctx);

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        EVP_PKEY_free(pkey);
        return SESAME_E_INTERNAL;
    }
    if (PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0,
                                      NULL, NULL) != 1) {
        BIO_free(bio);
        EVP_PKEY_free(pkey);
        return SESAME_E_INTERNAL;
    }
    n = BIO_get_mem_data(bio, &data);
    if (n <= 0 || data == NULL) {
        BIO_free(bio);
        EVP_PKEY_free(pkey);
        return SESAME_E_INTERNAL;
    }
    rc = sesame_emit(data, (size_t)n, priv_pem, priv_cap, priv_len);
    /* The private key was in this BIO; do not leave it in the heap. */
    OPENSSL_cleanse(data, (size_t)n);
    BIO_free(bio);
    if (rc != SESAME_OK) {
        EVP_PKEY_free(pkey);
        return rc;
    }

    rc = sesame_emit_public_pem(pkey, pub_pem, pub_cap, pub_len);
    EVP_PKEY_free(pkey);
    return rc;
}

int sesame_rsa_public_from_private(const char *priv_pem, size_t priv_pem_len,
                                   char *pub_pem, size_t pub_cap,
                                   size_t *pub_len)
{
    EVP_PKEY *pkey = NULL;
    int rc;

    rc = sesame_load_private(priv_pem, priv_pem_len, &pkey);
    if (rc != SESAME_OK) {
        return rc;
    }
    rc = sesame_emit_public_pem(pkey, pub_pem, pub_cap, pub_len);
    EVP_PKEY_free(pkey);
    return rc;
}

int sesame_rsa_public_params(const char *pub_pem, size_t pub_pem_len,
                             uint8_t *n, size_t n_cap, size_t *n_len,
                             uint8_t *e, size_t e_cap, size_t *e_len)
{
    EVP_PKEY *pkey = NULL;
    int rc_n;
    int rc_e;
    int rc;

    rc = sesame_load_public(pub_pem, pub_pem_len, &pkey);
    if (rc != SESAME_OK) {
        return rc;
    }
    /* both are attempted, so that a size query fills in both lengths */
    rc_n = sesame_emit_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N,
                                n, n_cap, n_len);
    rc_e = sesame_emit_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E,
                                e, e_cap, e_len);
    EVP_PKEY_free(pkey);
    return rc_n != SESAME_OK ? rc_n : rc_e;
}

int sesame_rsa_public_from_params(const uint8_t *n, size_t n_len,
                                  const uint8_t *e, size_t e_len,
                                  char *pub_pem, size_t pub_cap,
                                  size_t *pub_len)
{
    BIGNUM *bn_n = NULL;
    BIGNUM *bn_e = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    int rc = SESAME_E_INTERNAL;

    if (n == NULL || n_len == 0 || e == NULL || e_len == 0 ||
        pub_len == NULL) {
        return SESAME_E_BAD_ARG;
    }
    if (n_len > INT_MAX || e_len > INT_MAX) {
        return SESAME_E_BAD_ARG;
    }

    bn_n = BN_bin2bn(n, (int)n_len, NULL);
    bn_e = BN_bin2bn(e, (int)e_len, NULL);
    if (bn_n == NULL || bn_e == NULL) {
        goto done;
    }

    bld = OSSL_PARAM_BLD_new();
    if (bld == NULL) {
        goto done;
    }
    if (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn_n) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, bn_e) != 1) {
        goto done;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    if (params == NULL) {
        goto done;
    }

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (ctx == NULL) {
        goto done;
    }
    if (EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        /* malformed parameters are a bad key */
        rc = SESAME_E_BAD_KEY;
        goto done;
    }

    /* A published key set does not get to lower the bar. */
    rc = sesame_check_rsa(pkey);
    if (rc != SESAME_OK) {
        goto done;
    }
    rc = sesame_emit_public_pem(pkey, pub_pem, pub_cap, pub_len);

done:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(bn_e);
    BN_free(bn_n);
    return rc;
}

/* ------------------------------------------------------------------ */
/* RS256                                                               */
/* ------------------------------------------------------------------ */

int sesame_rs256_sign(const char *priv_pem, size_t priv_pem_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *md = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    uint8_t *buf = NULL;
    size_t need = 0;
    int rc;

    if (sig_len == NULL || (msg == NULL && msg_len > 0)) {
        return SESAME_E_BAD_ARG;
    }
    rc = sesame_load_private(priv_pem, priv_pem_len, &pkey);
    if (rc != SESAME_OK) {
        return rc;
    }

    md = EVP_MD_CTX_new();
    if (md == NULL) {
        EVP_PKEY_free(pkey);
        return SESAME_E_INTERNAL;
    }

    rc = SESAME_E_INTERNAL;
    if (EVP_DigestSignInit(md, &pctx, EVP_sha256(), NULL, pkey) != 1) {
        goto done;
    }
    /* RS256 means PKCS#1 v1.5 padding: set it explicitly */
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) {
        goto done;
    }
    if (EVP_DigestSignUpdate(md, msg, msg_len) != 1) {
        goto done;
    }
    if (EVP_DigestSignFinal(md, NULL, &need) != 1) {
        goto done;
    }
    buf = OPENSSL_malloc(need > 0 ? need : 1);
    if (buf == NULL) {
        goto done;
    }
    if (EVP_DigestSignFinal(md, buf, &need) != 1) {
        goto done;
    }
    /* the second call may report a shorter length than the first */
    rc = sesame_emit(buf, need, sig, sig_cap, sig_len);

done:
    if (buf != NULL) {
        OPENSSL_free(buf);
    }
    EVP_MD_CTX_free(md);   /* frees pctx, which it owns */
    EVP_PKEY_free(pkey);
    return rc;
}

int sesame_rs256_verify(const char *pub_pem, size_t pub_pem_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len)
{
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *md = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    int rc;
    int ok;

    if ((sig == NULL && sig_len > 0) || (msg == NULL && msg_len > 0)) {
        return SESAME_E_BAD_ARG;
    }
    /* an empty signature is a verification failure */
    if (sig_len == 0) {
        return SESAME_E_VERIFY_FAILED;
    }
    rc = sesame_load_public(pub_pem, pub_pem_len, &pkey);
    if (rc != SESAME_OK) {
        return rc;
    }

    md = EVP_MD_CTX_new();
    if (md == NULL) {
        EVP_PKEY_free(pkey);
        return SESAME_E_INTERNAL;
    }

    rc = SESAME_E_INTERNAL;
    if (EVP_DigestVerifyInit(md, &pctx, EVP_sha256(), NULL, pkey) != 1) {
        goto done;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) {
        goto done;
    }
    if (EVP_DigestVerifyUpdate(md, msg, msg_len) != 1) {
        goto done;
    }
    /* 1: valid, 0: invalid, anything else: a failure */
    ok = EVP_DigestVerifyFinal(md, sig, sig_len);
    if (ok == 1) {
        rc = SESAME_OK;
    } else {
        rc = SESAME_E_VERIFY_FAILED;
    }

done:
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    return rc;
}

/* ------------------------------------------------------------------ */
/* passwords and randomness                                            */
/* ------------------------------------------------------------------ */

int sesame_pbkdf2_sha256(const char *password, size_t password_len,
                         const uint8_t *salt, size_t salt_len,
                         uint32_t iterations,
                         uint8_t *out, size_t out_len)
{
    if (out == NULL || out_len == 0 || out_len > INT_MAX ||
        salt_len > INT_MAX || password_len > INT_MAX ||
        (password == NULL && password_len > 0) ||
        (salt == NULL && salt_len > 0)) {
        return SESAME_E_BAD_ARG;
    }
    if (iterations == 0 || iterations > (uint32_t)INT_MAX) {
        return SESAME_E_BAD_ARG;
    }
    if (PKCS5_PBKDF2_HMAC(password, (int)password_len,
                          salt, (int)salt_len,
                          (int)iterations, EVP_sha256(),
                          (int)out_len, out) != 1) {
        return SESAME_E_INTERNAL;
    }
    return SESAME_OK;
}

int sesame_secure_compare(const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len)
{
    if (a == NULL || b == NULL) {
        return SESAME_E_BAD_ARG;
    }
    if (a_len != b_len) {
        return SESAME_E_VERIFY_FAILED;
    }
    if (a_len == 0) {
        return SESAME_OK;
    }
    return CRYPTO_memcmp(a, b, a_len) == 0
        ? SESAME_OK
        : SESAME_E_VERIFY_FAILED;
}

int sesame_sha256(const uint8_t *data, size_t len, uint8_t *out)
{
    unsigned int written = 0;

    if (out == NULL || (data == NULL && len > 0)) {
        return SESAME_E_BAD_ARG;
    }
    if (EVP_Digest(data, len, out, &written, EVP_sha256(), NULL) != 1) {
        return SESAME_E_INTERNAL;
    }
    if (written != SESAME_SHA256_LENGTH) {
        return SESAME_E_INTERNAL;
    }
    return SESAME_OK;
}

int sesame_random_bytes(uint8_t *out, size_t len)
{
    if (out == NULL || len == 0 || len > INT_MAX) {
        return SESAME_E_BAD_ARG;
    }
    /* RAND_bytes: the outputs are codes, tokens and salts */
    if (RAND_bytes(out, (int)len) != 1) {
        return SESAME_E_INTERNAL;
    }
    return SESAME_OK;
}
