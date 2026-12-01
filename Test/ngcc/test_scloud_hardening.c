/* Real Scloud code with isolated failure hooks; link core only. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sym/keccak.h"
#include "ngcc/drng.h"

static size_t hash_calls, fail_hash, live_work, work_size;
static size_t rng_calls, fail_rng;
static int fail_alloc, bad_clear;
static int fault_init(KECCAK1600_CTX *s, unsigned char p, size_t b)
{
    if (++hash_calls == fail_hash) { memset(s, 0x55, sizeof(*s)); return 0; }
    return sha3_init(s, p, b);
}
static int fault_update(KECCAK1600_CTX *s, const void *p, size_t n)
{
    if (++hash_calls == fail_hash) return 0;
    return sha3_update(s, p, n);
}
static int fault_final(unsigned char *p, KECCAK1600_CTX *s)
{
    if (++hash_calls == fail_hash) { memset(p, 0x55, 64); return 0; }
    return sha3_final(p, s);
}
static void *work_malloc(size_t n)
{
    if (fail_alloc) return NULL;
    void *p = malloc(n);
    if (p) { ++live_work; work_size = n; }
    return p;
}
static void work_free(void *p)
{
    if (p) {
        for (size_t i = 0; i < work_size; ++i)
            if (((const uint8_t *)p)[i] != 0) bad_clear = 1;
        --live_work;
    }
    free(p);
}
#define malloc work_malloc
#define free work_free
#define sha3_init fault_init
#define sha3_update fault_update
#define sha3_final fault_final
#include "../../alg/ngcc_scloud/scloud.c"
#undef malloc
#undef free
#undef sha3_init
#undef sha3_update
#undef sha3_final

static int rng(void *ctx, uint8_t *out, size_t n)
{
    if (++rng_calls == fail_rng) { memset(out, 0x66, n); return -1; }
    return get_random_number((DRNG_ctx *)ctx, out, (unsigned long long)n * 8);
}
static int sentinel(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (p[i] != 0xa5) return 0;
    return 1;
}
static int reject_matches(uint8_t *ct, const uint8_t *sk, const uint8_t original[16])
{
    uint8_t expected[16], got[16], repeated[16], input[1 + 64 + PQC_SCLOUD_CT_BYTES];
    input[0] = 0x4b;
    memcpy(input + 1, sk + SC_SK_Z, 64);
    memcpy(input + 65, ct, PQC_SCLOUD_CT_BYTES);
    shake256(expected, 16, input, sizeof(input));
    return pqc_scloud_decaps(got, ct, sk) ||
           pqc_scloud_decaps(repeated, ct, sk) ||
           memcmp(got, expected, 16) || memcmp(got, repeated, 16) ||
           !memcmp(got, original, 16);
}
int main(void)
{
    uint8_t pk[PQC_SCLOUD_PK_BYTES], sk[PQC_SCLOUD_SK_BYTES], ct[PQC_SCLOUD_CT_BYTES];
    uint8_t ss[16], opened[16], seed[64] = {17};
    uint8_t out_pk[sizeof(pk)], out_sk[sizeof(sk)], out_ct[sizeof(ct)], out_ss[16];
    DRNG_ctx random;
    if (init_random_number(&random, seed, sizeof(seed))) return 1;
    for (size_t i = 0; i < 20; ++i)
        if (pqc_scloud_keypair_rng(pk, sk, rng, &random) ||
            pqc_scloud_encaps_rng(ct, ss, pk, rng, &random) ||
            pqc_scloud_decaps(opened, ct, sk) || memcmp(opened, ss, 16)) return 1;

    /* Both boundaries of C1/C2 plus 64 distributed mutations. Check the exact
     * specified SHAKE256(0x4b || z || received_ct) implicit rejection value. */
    const size_t edges[] = {0, 1, SC_PK_MATRIX - 1, SC_PK_MATRIX,
                           SC_PK_MATRIX + 1, PQC_SCLOUD_CT_BYTES - 1};
    for (size_t i = 0; i < 70; ++i) {
        size_t pos = i < 6 ? edges[i] : (i - 6) * (PQC_SCLOUD_CT_BYTES - 1) / 63;
        uint8_t bit = (uint8_t)(1u << (i % 8));
        ct[pos] ^= bit;
        if (reject_matches(ct, sk, ss)) return 2;
        ct[pos] ^= bit;
    }
    memset(out_ct, 0, sizeof(out_ct));
    if (reject_matches(out_ct, sk, ss)) return 2;
    memset(out_ct, 0xff, sizeof(out_ct));
    if (reject_matches(out_ct, sk, ss)) return 2;

    const size_t calls[3] = {11, 17, 13};
    size_t total_faults = 0;
    for (unsigned op = 0; op < 3; ++op) {
        hash_calls = 0;
        int rc = op == 0 ? pqc_scloud_keypair_rng(out_pk, out_sk, rng, &random) :
                 op == 1 ? pqc_scloud_encaps_rng(out_ct, out_ss, pk, rng, &random) :
                           pqc_scloud_decaps(out_ss, ct, sk);
        if (rc || hash_calls != calls[op]) {
            fprintf(stderr, "Scloud hash control op=%u observed=%zu expected=%zu\n", op, hash_calls, calls[op]);
            return 3;
        }
        for (size_t site = 0; site <= calls[op]; ++site) {
            memset(out_pk, 0xa5, sizeof(out_pk)); memset(out_sk, 0xa5, sizeof(out_sk));
            memset(out_ct, 0xa5, sizeof(out_ct)); memset(out_ss, 0xa5, sizeof(out_ss));
            hash_calls = 0; fail_hash = site; fail_alloc = site == 0;
            rc = op == 0 ? pqc_scloud_keypair_rng(out_pk, out_sk, rng, &random) :
                 op == 1 ? pqc_scloud_encaps_rng(out_ct, out_ss, pk, rng, &random) :
                           pqc_scloud_decaps(out_ss, ct, sk);
            if (!rc || live_work || bad_clear ||
                !sentinel(out_pk, sizeof(out_pk)) || !sentinel(out_sk, sizeof(out_sk)) ||
                !sentinel(out_ct, sizeof(out_ct)) || !sentinel(out_ss, sizeof(out_ss))) {
                fprintf(stderr, "Scloud fault failure op=%u site=%zu\n", op, site);
                return 4;
            }
            fail_hash = 0; fail_alloc = 0;
            if (site) ++total_faults;
        }
    }
    for (unsigned op = 0; op < 2; ++op)
        for (size_t site = 1; site <= (op == 0 ? 2u : 1u); ++site) {
            rng_calls = 0; fail_rng = site;
            int rc = op == 0 ? pqc_scloud_keypair_rng(out_pk, out_sk, rng, &random) :
                              pqc_scloud_encaps_rng(out_ct, out_ss, pk, rng, &random);
            fail_rng = 0;
            if (!rc || live_work || bad_clear ||
                !sentinel(out_pk, sizeof(out_pk)) || !sentinel(out_sk, sizeof(out_sk)) ||
                !sentinel(out_ct, sizeof(out_ct)) || !sentinel(out_ss, sizeof(out_ss))) return 5;
        }
    if (!pqc_scloud_keypair_rng(NULL, sk, rng, &random) ||
        !pqc_scloud_keypair_rng(pk, NULL, rng, &random) ||
        !pqc_scloud_encaps_rng(NULL, ss, pk, rng, &random) ||
        !pqc_scloud_encaps_rng(ct, NULL, pk, rng, &random) ||
        !pqc_scloud_encaps_rng(ct, ss, NULL, rng, &random) ||
        !pqc_scloud_decaps(NULL, ct, sk) || !pqc_scloud_decaps(ss, NULL, sk) ||
        !pqc_scloud_decaps(ss, ct, NULL)) return 6;

    /* Round-trip all one-hot labels and 256 deterministic full-width labels. */
    for (unsigned i = 0; i < 384; ++i) {
        uint8_t message[16] = {0}, decoded[16];
        uint16_t encoded[64];
        if (i < 128) message[i / 8] = (uint8_t)(1u << (i % 8));
        else if (get_random_number(&random, message, 128)) return 7;
        msg_encode(message, encoded);
        msg_decode(encoded, decoded);
        if (memcmp(message, decoded, 16)) return 7;
    }
    printf("Scloud: 20 roundtrips, 72 implicit-rejection cases, %zu hash-status, 3 workspace, 3 RNG faults, 384 BW32 labels passed\n", total_faults);
    return 0;
}
