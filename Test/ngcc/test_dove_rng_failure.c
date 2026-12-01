/* Fault injection into the actual reference translation unit: RNG, allocation,
 * or XOF errors must not produce a key or signature from invalid key material.
 * No linker wrapping is needed. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"

static unsigned rng_calls;
static int rng_result;
static int fail_derivation;
static unsigned allocation_calls, fail_allocation;

static void *test_malloc(size_t size)
{
    ++allocation_calls;
    return allocation_calls == fail_allocation ? NULL : malloc(size);
}

static int fail_random_number(DRNG_ctx *ctx, unsigned char *out,
                              unsigned long long bits)
{
    (void)ctx;
    ++rng_calls;
    /* A failing generator is allowed to have partially written its output. */
    memset(out, 0x42, (size_t)((bits + 7) / 8));
    return rng_result;
}

static int test_pseudoXOF(unsigned long long bits, const unsigned char *msg,
                         unsigned long long length, unsigned char *out)
{
    if (fail_derivation) {
        /* Keep the baseline deterministic while returning an explicit error. */
        memset(out, 0x42, (size_t)((bits + 7) / 8));
        fail_derivation = 0;
        return -2;
    }
    return pseudoXOF(bits, msg, length, out);
}

#define malloc test_malloc
#define pseudoXOF test_pseudoXOF
#define get_random_number fail_random_number
#ifndef PQC_DOVE_REFERENCE_SOURCE
#define PQC_DOVE_REFERENCE_SOURCE "../../alg/ngcc_dove/reference/SIG_AlgorithmInstance.c"
#endif
#include PQC_DOVE_REFERENCE_SOURCE
#undef malloc
#undef pseudoXOF
#undef get_random_number

DRNG_ctx drng_algorithm;

static int test_keygen_failure(int fail_rng, unsigned allocation, int fail_xof)
{
    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    uint8_t *pk = malloc((size_t)pk_len);
    uint8_t *sk = malloc((size_t)sk_len);
    if (pk == NULL || sk == NULL) {
        free(pk);
        free(sk);
        return 1;
    }
    memset(pk, 0xa5, (size_t)pk_len);
    memset(sk, 0xa5, (size_t)sk_len);
    rng_calls = allocation_calls = 0;
    rng_result = fail_rng ? -2 : 0;
    fail_derivation = fail_xof;
    fail_allocation = allocation;
    int failed = sig_keygen(pk, &pk_len, sk, &sk_len) == 0 || rng_calls != 1;
    for (size_t i = 0; i < (size_t)pk_len; ++i)
        failed |= pk[i] != 0xa5;
    for (size_t i = 0; i < (size_t)sk_len; ++i)
        failed |= sk[i] != 0xa5;
    free(pk);
    free(sk);
    if (failed) {
        fputs("FAIL: DOVE accepted failed key material generation or wrote keys\n", stderr);
        return 1;
    }
    return 0;
}

static int test_sign_derivation_failure(unsigned allocation, int fail_xof)
{
    unsigned char sk[DOVE_SK_SEED_BYTES] = {0};
    unsigned char sig[DOVE_N + DOVE_SALT_BYTES];
    unsigned char message = 0;
    unsigned long long siglen = sizeof(sig);
    memset(sig, 0xa5, sizeof(sig));
    allocation_calls = 0;
    fail_allocation = allocation;
    fail_derivation = fail_xof;
    int failed = sig_sign(sk, sizeof(sk), &message, 1, sig, &siglen) == 0;
    for (size_t i = 0; i < sizeof(sig); ++i)
        failed |= sig[i] != 0xa5;
    if (failed)
        fputs("FAIL: DOVE accepted failed signing-key expansion\n", stderr);
    return failed != 0;
}

int main(int argc, char **argv)
{
    int failed = 0;
    if (argc == 1 || strcmp(argv[1], "rng") == 0)
        failed |= test_keygen_failure(1, 0, 0);
    if (argc == 1 || strcmp(argv[1], "xof") == 0) {
        failed |= test_keygen_failure(0, 0, 1);
        failed |= test_sign_derivation_failure(0, 1);
    }
    if (argc == 1 || strcmp(argv[1], "allocation") == 0) {
        failed |= test_keygen_failure(0, 2, 0);
        failed |= test_sign_derivation_failure(1, 0);
        failed |= test_sign_derivation_failure(2, 0);
    }
    if (!failed)
        puts("PASS: DOVE propagates key-material RNG/allocation/XOF failures");
    return failed != 0;
}
