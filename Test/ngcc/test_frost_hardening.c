/* Exercise actual Frost code with isolated RNG/XOF/workspace failure hooks.
 * No fault hook or global RNG state is present in the production library. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ngcc/auxfunc.h"
#include "ngcc/drng.h"

static size_t xof_count, fail_xof, work_live, work_size;
static int fail_alloc, bad_cleanup;

static int fault_xof(unsigned long long bits, const unsigned char *in,
                     unsigned long long input_bits, unsigned char *out)
{
    if (++xof_count == fail_xof) {
        memset(out, 0x55, (size_t)((bits + 7) / 8));
        return -1;
    }
    return pseudoXOF(bits, in, input_bits, out);
}
static void *work_malloc(size_t size)
{
    if (fail_alloc) return NULL;
    void *p = malloc(size);
    if (p != NULL) { ++work_live; work_size = size; }
    return p;
}
static void work_free(void *p)
{
    if (p != NULL) {
        const uint8_t *bytes = p;
        for (size_t i = 0; i < work_size; ++i)
            if (bytes[i] != 0) bad_cleanup = 1;
        --work_live;
    }
    free(p);
}
#define pseudoXOF fault_xof
#define malloc work_malloc
#define free work_free
#include "../../alg/ngcc_frost/frost.c"
#undef pseudoXOF
#undef malloc
#undef free

static int rng(void *ctx, uint8_t *out, size_t n)
{
    return get_random_number((DRNG_ctx *)ctx, out, (unsigned long long)n * 8);
}
static int rng_fail(void *ctx, uint8_t *out, size_t n)
{
    (void)ctx;
    memset(out, 0x66, n);
    return -1;
}
static int sentinel(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (p[i] != 0xa5) return 0;
    return 1;
}

int main(void)
{
    uint8_t pk[PQC_FROST_PK_BYTES], sk[PQC_FROST_SK_BYTES], ct[PQC_FROST_CT_BYTES];
    uint8_t ss[16], decoded[16], reject[16], expected[16];
    uint8_t out_pk[sizeof(pk)], out_sk[sizeof(sk)], out_ct[sizeof(ct)], out_ss[16];
    uint8_t seed[64] = {9};
    DRNG_ctx random;
    if (init_random_number(&random, seed, sizeof(seed)) ||
        pqc_frost_keypair_rng(pk, sk, rng, &random) ||
        pqc_frost_encaps_rng(ct, ss, pk, rng, &random) ||
        pqc_frost_decaps(decoded, ct, sk) || memcmp(ss, decoded, 16)) return 1;

    /* Ciphertext mutation at all three format regions must yield the exact
     * specified implicit-rejection key H(ct || z), without a validity error. */
    const size_t positions[] = {0, CT_U_PACKED, PQC_FROST_CT_BYTES - 1};
    for (size_t n = 0; n < sizeof(positions) / sizeof(positions[0]); ++n) {
        uint8_t input[PQC_FROST_CT_BYTES + 16];
        ct[positions[n]] ^= 0x80;
        memcpy(input, ct, sizeof(ct));
        memcpy(input + sizeof(ct), sk + SK_Z, 16);
        if (pseudoXOF(128, input, sizeof(input) * 8, expected) ||
            pqc_frost_decaps(reject, ct, sk) || memcmp(expected, reject, 16) ||
            pqc_frost_decaps(decoded, ct, sk) || memcmp(reject, decoded, 16) ||
            !memcmp(ss, reject, 16)) return 1;
        ct[positions[n]] ^= 0x80;
    }

    const size_t calls[3] = {4, 7, 8};
    for (unsigned operation = 0; operation < 3; ++operation) {
        /* A successful control checks that every failure site below exists. */
        xof_count = 0;
        int rc = operation == 0 ? pqc_frost_keypair_rng(out_pk, out_sk, rng, &random) :
                 operation == 1 ? pqc_frost_encaps_rng(out_ct, out_ss, pk, rng, &random) :
                                  pqc_frost_decaps(out_ss, ct, sk);
        if (rc || xof_count != calls[operation]) return 1;
        for (size_t failure = 0; failure <= calls[operation]; ++failure) {
            memset(out_pk, 0xa5, sizeof(out_pk)); memset(out_sk, 0xa5, sizeof(out_sk));
            memset(out_ct, 0xa5, sizeof(out_ct)); memset(out_ss, 0xa5, sizeof(out_ss));
            xof_count = 0; fail_xof = failure; fail_alloc = failure == 0;
            rc = operation == 0 ? pqc_frost_keypair_rng(out_pk, out_sk, rng, &random) :
                 operation == 1 ? pqc_frost_encaps_rng(out_ct, out_ss, pk, rng, &random) :
                                  pqc_frost_decaps(out_ss, ct, sk);
            if (rc == 0 || work_live || bad_cleanup ||
                !sentinel(out_pk, sizeof(out_pk)) || !sentinel(out_sk, sizeof(out_sk)) ||
                !sentinel(out_ct, sizeof(out_ct)) || !sentinel(out_ss, sizeof(out_ss))) {
                fprintf(stderr, "Frost fault failed: op=%u site=%zu\n", operation, failure);
                return 1;
            }
            fail_xof = 0; fail_alloc = 0;
        }
    }
    if (pqc_frost_keypair_rng(out_pk, out_sk, rng_fail, NULL) == 0 ||
        pqc_frost_encaps_rng(out_ct, out_ss, pk, rng_fail, NULL) == 0 ||
        !sentinel(out_pk, sizeof(out_pk)) || !sentinel(out_sk, sizeof(out_sk)) ||
        !sentinel(out_ct, sizeof(out_ct)) || !sentinel(out_ss, sizeof(out_ss)) ||
        work_live || bad_cleanup) return 1;
    if (!pqc_frost_keypair_rng(NULL, sk, rng, &random) ||
        !pqc_frost_keypair_rng(pk, NULL, rng, &random) ||
        !pqc_frost_encaps_rng(NULL, ss, pk, rng, &random) ||
        !pqc_frost_encaps_rng(ct, NULL, pk, rng, &random) ||
        !pqc_frost_encaps_rng(ct, ss, NULL, rng, &random) ||
        !pqc_frost_decaps(NULL, ct, sk) || !pqc_frost_decaps(ss, NULL, sk) ||
        !pqc_frost_decaps(ss, ct, NULL)) return 1;

    /* E8 labels round-trip at every one-block 16-bit message value. */
    for (unsigned value = 0; value < 65536; ++value) {
        uint8_t message[16] = {0}, recovered[16];
        uint16_t encoded[64];
        message[0] = (uint8_t)value; message[1] = (uint8_t)(value >> 8);
        frost_e8_encode_u16(encoded, message);
        frost_e8_decode_u16(recovered, encoded);
        if (memcmp(message, recovered, sizeof(message))) return 1;
    }
    puts("Frost: 19 XOF, 3 workspace, 2 RNG faults; implicit rejection and E8 passed");
    return 0;
}
