/* Targeted regressions for sign-33-8 and the VDOO API input guards.
 * "padding" runs only the alias witness, including honest/tamper controls;
 * "lengths" runs only invalid-input checks. No argument runs both. */
#include "SIG_AlgorithmInstance.h"
#include "api.h"
#include "core/pqc_signature.h"
#include "ngcc/drng.h"
#include "vdoo_keypair.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition, description) do { \
    if (!(condition)) { \
        fprintf(stderr, "VDOO hardening: %s\n", description); \
        return 1; \
    } \
} while (0)

static int invalid_inputs(void)
{
    uint8_t byte = 0;
    unsigned long long n = 0;
    size_t out_len = 0;
    /* pseudoXOF appends a 32-bit counter before hashing the message. */
    const unsigned long long bit_overflow = (ULLONG_MAX - 32ULL) / 8 + 1;
    const pqc_signature *algorithm = pqc_ngcc_vdoo_algorithm();

    /* Deliberately tiny buffers: each rejection must precede any buffer read. */
    CHECK(sig_keygen(&byte, NULL, &byte, &n) != 0, "NULL key-length output accepted");
    CHECK(crypto_sign_keypair(NULL, &byte) != 0, "NULL public key accepted");
    CHECK(sig_sign(&byte, CRYPTO_SECRETKEYBYTES, &byte, ULLONG_MAX,
                   &byte, &n) != 0, "detached signing length wrapped");
    CHECK(sig_verify(&byte, CRYPTO_PUBLICKEYBYTES, &byte, CRYPTO_BYTES,
                     &byte, ULLONG_MAX) != 0, "detached verification length wrapped");
    CHECK(sig_sign(&byte, CRYPTO_SECRETKEYBYTES, &byte, bit_overflow,
                   &byte, &n) != 0, "detached signing bit length wrapped");
    CHECK(sig_verify(&byte, CRYPTO_PUBLICKEYBYTES, &byte, CRYPTO_BYTES,
                     &byte, bit_overflow) != 0, "detached verification bit length wrapped");
    CHECK(sig_sign(&byte, CRYPTO_SECRETKEYBYTES, &byte, 1,
                   &byte, NULL) != 0, "NULL signature-length output accepted");
    CHECK(sig_verify(&byte, CRYPTO_PUBLICKEYBYTES, &byte, CRYPTO_BYTES + 1,
                     &byte, 1) != 0, "detached signature boundary ignored");
    CHECK(sig_verify(&byte, CRYPTO_PUBLICKEYBYTES, &byte, CRYPTO_BYTES - 1,
                     &byte, 1) != 0, "short detached signature accepted");
    CHECK(crypto_sign(&byte, &n, &byte, ULLONG_MAX, &byte) != 0,
          "signed-message output length wrapped");
    CHECK(crypto_sign(&byte, &n, &byte, bit_overflow, &byte) != 0,
          "signed-message bit length wrapped");
    CHECK(crypto_sign_open(&byte, &n, &byte, ULLONG_MAX, &byte) != 0,
          "signed-message opening bit length wrapped");
    CHECK(crypto_sign_open(&byte, NULL, &byte, CRYPTO_BYTES, &byte) != 0,
          "NULL opened-message length accepted");
    CHECK(algorithm->sign(&byte, &out_len, &byte, SIZE_MAX, &byte) != 0,
          "unified signing output length wrapped");
    CHECK(algorithm->sign(&byte, NULL, &byte, 1, &byte) != 0,
          "unified signing accepted NULL length");
    CHECK(algorithm->open(&byte, &out_len, NULL, algorithm->signature_bytes,
                          &byte) != 0, "unified opening accepted NULL signature");
    puts("VDOO invalid-input regression passed");
    return 0;
}

static int padding_aliases(void)
{
    uint8_t seed[32] = {0x56, 0x44, 0x4f, 0x4f, 0x08};
    uint8_t message[] = "VDOO canonical response test";
    const size_t message_len = sizeof(message) - 1;
    unsigned long long pk_len = CRYPTO_PUBLICKEYBYTES;
    unsigned long long sk_len = CRYPTO_SECRETKEYBYTES;
    unsigned long long sig_len = CRYPTO_BYTES;
    uint8_t *pk = malloc((size_t)pk_len);
    uint8_t *sk = malloc((size_t)sk_len);
    uint8_t signature[CRYPTO_BYTES];
    uint8_t signed_message[CRYPTO_BYTES + sizeof(message)];
    uint8_t opened[sizeof(signed_message)];
    size_t opened_len = 0;
    const pqc_signature *algorithm = pqc_ngcc_vdoo_algorithm();
    int rc = 1;

    if (pk == NULL || sk == NULL)
        goto done;
    if (init_random_number(&pqc_ngcc_vdoo_drng, seed, sizeof(seed)) != 0 ||
        sig_keygen(pk, &pk_len, sk, &sk_len) != 0 ||
        sig_sign(sk, sk_len, message, message_len, signature, &sig_len) != 0 ||
        sig_len != CRYPTO_BYTES ||
        sig_verify(pk, pk_len, signature, sig_len, message, message_len) != 0) {
        fprintf(stderr, "VDOO hardening: honest signature failed\n");
        goto done;
    }

    memcpy(signed_message, signature, CRYPTO_BYTES);
    memcpy(signed_message + CRYPTO_BYTES, message, message_len);
    if (algorithm->open(opened, &opened_len, signed_message,
                        CRYPTO_BYTES + message_len, pk) != 0 ||
        opened_len != message_len || memcmp(opened, message, message_len) != 0) {
        fprintf(stderr, "VDOO hardening: honest unified opening failed\n");
        goto done;
    }

#if VDOO_Q == 16 && (VDOO_N & 1)
    const uint8_t canonical = signature[VDOO_N_BYTE - 1];
    if ((canonical & 0xf0u) != 0) {
        fprintf(stderr, "VDOO hardening: signer emitted noncanonical padding\n");
        goto done;
    }
    for (unsigned nibble = 1; nibble < 16; ++nibble) {
        signature[VDOO_N_BYTE - 1] = canonical | (uint8_t)(nibble << 4);
        signed_message[VDOO_N_BYTE - 1] = signature[VDOO_N_BYTE - 1];
        if (sig_verify(pk, pk_len, signature, sig_len, message, message_len) == 0 ||
            algorithm->open(opened, &opened_len, signed_message,
                            CRYPTO_BYTES + message_len, pk) == 0) {
            fprintf(stderr, "VDOO hardening: sign-33-8 padding alias %u accepted\n", nibble);
            goto done;
        }
    }
    signature[VDOO_N_BYTE - 1] = canonical;
    puts("VDOO sign-33-8: all 15 padding aliases rejected");
#else
    puts("VDOO sign-33-8: no packed-response padding in this parameter set");
#endif

    signature[VDOO_N_BYTE - 1] ^= 1;
    if (sig_verify(pk, pk_len, signature, sig_len, message, message_len) == 0) {
        fprintf(stderr, "VDOO hardening: changed response element accepted\n");
        goto done;
    }
    signature[VDOO_N_BYTE - 1] ^= 1;
    message[0] ^= 1;
    if (sig_verify(pk, pk_len, signature, sig_len, message, message_len) == 0) {
        fprintf(stderr, "VDOO hardening: changed message accepted\n");
        goto done;
    }
    message[0] ^= 1;
    /* Empty messages remain supported, including a NULL message pointer. */
    if (sig_sign(sk, sk_len, NULL, 0, signature, &sig_len) != 0 ||
        sig_verify(pk, pk_len, signature, sig_len, NULL, 0) != 0) {
        fprintf(stderr, "VDOO hardening: empty message round trip failed\n");
        goto done;
    }
    rc = 0;
done:
    free(sk);
    free(pk);
    return rc;
}

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "padding") != 0 &&
                    strcmp(argv[1], "lengths") != 0)) {
        fprintf(stderr, "usage: %s [padding|lengths]\n", argv[0]);
        return 2;
    }
    if (argc == 1 || strcmp(argv[1], "lengths") == 0)
        if (invalid_inputs() != 0)
            return 1;
    if (argc == 1 || strcmp(argv[1], "padding") == 0)
        if (padding_aliases() != 0)
            return 1;
    return 0;
}
