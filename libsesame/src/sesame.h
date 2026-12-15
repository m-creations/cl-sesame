/* SPDX-FileCopyrightText: © 2024 m-creations GmbH */
/* SPDX-License-Identifier: AGPL-3.0-or-later */

/*
 * libsesame -- flat C shim over OpenSSL for JOSE operations.
 *
 * This header includes only <stddef.h> and <stdint.h>. Keys cross the
 * boundary as PEM text.
 *
 * Buffer convention: every function writing a variable-length result
 * takes a caller-owned buffer with its capacity, and writes the actual
 * length through an out-parameter. When the buffer is too small the
 * call returns SESAME_E_SMALL_BUFFER and writes the required length,
 * so passing a capacity of 0 is a size query.
 */

#ifndef SESAME_H
#define SESAME_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes. SESAME_OK is success; every other code is negative. */
#define SESAME_OK              0
#define SESAME_E_INTERNAL     -1  /* OpenSSL failed; no more detail available */
#define SESAME_E_SMALL_BUFFER -2  /* out-param holds the required length */
#define SESAME_E_BAD_KEY      -3  /* PEM did not parse */
#define SESAME_E_NOT_RSA      -4  /* parsed, but not an RSA key */
#define SESAME_E_WEAK_KEY     -5  /* RSA key below SESAME_MIN_RSA_BITS */
#define SESAME_E_BAD_ARG      -6  /* NULL pointer or nonsensical length */

/* a signature that does not verify; reported apart from errors */
#define SESAME_E_VERIFY_FAILED -7

/* Keys below this size are refused. */
#define SESAME_MIN_RSA_BITS 2048

/*
 * Generate an RSA key pair, returning both halves as PEM text.
 *
 * priv_pem receives a PKCS#8 private key, pub_pem a SubjectPublicKeyInfo
 * public key. Neither is NUL-terminated; the written lengths are
 * authoritative. Refuses bits < SESAME_MIN_RSA_BITS.
 *
 * A zero-capacity call is no size query here: every call generates a
 * new key. Supply buffers large enough the first time; 8 KiB covers a
 * 4096-bit key.
 */
int sesame_rsa_generate(int bits,
                        char *priv_pem, size_t priv_cap, size_t *priv_len,
                        char *pub_pem, size_t pub_cap, size_t *pub_len);

/* Derive the public key of a private key, as PEM. */
int sesame_rsa_public_from_private(const char *priv_pem, size_t priv_pem_len,
                                   char *pub_pem, size_t pub_cap,
                                   size_t *pub_len);

/* Sign msg with RSASSA-PKCS1-v1_5 over SHA-256 (JOSE "RS256"). */
int sesame_rs256_sign(const char *priv_pem, size_t priv_pem_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t *sig, size_t sig_cap, size_t *sig_len);

/*
 * Verify an RS256 signature.
 *
 * Returns SESAME_OK when the signature is valid and
 * SESAME_E_VERIFY_FAILED when it is not.
 */
int sesame_rs256_verify(const char *pub_pem, size_t pub_pem_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len);

/*
 * The modulus and public exponent of an RSA public key, as big-endian
 * unsigned integers with no leading zero octets -- the form JSON Web
 * Key "n" and "e" members carry once base64url-encoded.
 */
int sesame_rsa_public_params(const char *pub_pem, size_t pub_pem_len,
                             uint8_t *n, size_t n_cap, size_t *n_len,
                             uint8_t *e, size_t e_cap, size_t *e_len);

/*
 * Build an RSA public key from a modulus and exponent, as PEM.
 *
 * The inverse of sesame_rsa_public_params. Both are big-endian unsigned
 * integers. Refuses a key below SESAME_MIN_RSA_BITS.
 */
int sesame_rsa_public_from_params(const uint8_t *n, size_t n_len,
                                  const uint8_t *e, size_t e_len,
                                  char *pub_pem, size_t pub_cap,
                                  size_t *pub_len);

/*
 * PBKDF2-HMAC-SHA256. out_len is exact: the caller chooses the derived
 * key length and the whole buffer is filled.
 */
int sesame_pbkdf2_sha256(const char *password, size_t password_len,
                         const uint8_t *salt, size_t salt_len,
                         uint32_t iterations,
                         uint8_t *out, size_t out_len);

/*
 * Constant-time comparison.
 *
 * Returns SESAME_OK when equal and SESAME_E_VERIFY_FAILED when not.
 * Differing lengths return SESAME_E_VERIFY_FAILED immediately.
 */
int sesame_secure_compare(const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len);

/*
 * Cryptographically secure random bytes, for salts, authorisation
 * codes, refresh tokens and PKCE verifiers.
 */
int sesame_random_bytes(uint8_t *out, size_t len);

/* Length of a SHA-256 digest, in octets. */
#define SESAME_SHA256_LENGTH 32

/* Plain SHA-256. out must have room for SESAME_SHA256_LENGTH octets. */
int sesame_sha256(const uint8_t *data, size_t len, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif /* SESAME_H */
