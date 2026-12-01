/* DTRU-Light, NGCC kem-14: submitted code/KAT encoding (including the published
 * kem-14-5 specification mapping discrepancy), n=512, q=769, R=Z_q[x]/(x^512+1).
 * Source: ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * The FO fallback follows specification Fig.2: H1(ID(pk),z,c), where this profile
 * takes ID(pk)=pk[0:33] and H1 is the first32 bytes of the shared 512-bit hash.
 * Its fixed577-byte input is disjoint from the honest H input's fixed49 bytes.
 * This intentionally corrects invalid-ciphertext outputs; honest KATs are kept.
 * DFR/proof estimates and physical side channels are not certified here. */
#include "internal.h"
#include "reference/dtru.h"
#include "ngcc/rng.h"
#include "ngcc/auxfunc.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>

static int derive(uint8_t expanded[416], const uint8_t prefix[33], const uint8_t msg[16])
{
    uint8_t input[49];
    memcpy(input, prefix, 33);
    memcpy(input + 33, msg, 16);
    int rc = pseudohash(512, input, sizeof(input) * 8, expanded);
    if (rc == 0) rc = pseudoXOF(384 * 8, expanded + 32, 32 * 8, expanded + 32);
    pqc_secure_clear(input, sizeof(input));
    return rc;
}
int pqc_dtrulight_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                                  pqc_rng_func rng, void *ctx)
{
    if (pk == NULL || sk == NULL || pklen != 640 || sklen != 864) return -1;
    pqc_ngcc_rng r;
    uint8_t coins[384], local_pk[640], local_sk[864];
    int rc = pqc_ngcc_rng_init(&r, rng, ctx);
    if (rc != 0) goto cleanup;
    rc = -1;
    for (unsigned attempt = 0; attempt < 256; ++attempt) {
        if (pqc_ngcc_rng_bytes(&r, coins, sizeof(coins)) != 0) goto cleanup;
        if (pke_keygen(local_pk, local_sk, coins) == 0) { rc = 0; break; }
    }
    if (rc != 0) goto cleanup;
    memcpy(local_sk + 192, local_pk, sizeof(local_pk));
    rc = pqc_ngcc_rng_bytes(&r, local_sk + 832, 32);
    if (rc == 0) {
        memcpy(pk, local_pk, sizeof(local_pk));
        memcpy(sk, local_sk, sizeof(local_sk));
    }
cleanup:
    pqc_ngcc_rng_clear(&r);
    pqc_secure_clear(coins, sizeof(coins));
    pqc_secure_clear(local_sk, sizeof(local_sk));
    pqc_secure_clear(local_pk, sizeof(local_pk));
    if (rc != 0) { memset(pk, 0, pklen); pqc_secure_clear(sk, sklen); }
    return rc == 0 ? 0 : -1;
}
int pqc_dtrulight_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                                 const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx)
{
    if (ct == NULL || ss == NULL || pk == NULL || ctlen != 512 || sslen != 32 || pklen != 640) return -1;
    pqc_ngcc_rng r;
    uint8_t msg[16], expanded[416], local_ct[512];
    int rc = pqc_ngcc_rng_init(&r, rng, ctx);
    if (rc == 0) rc = pqc_ngcc_rng_bytes(&r, msg, sizeof(msg));
    if (rc == 0) rc = derive(expanded, pk, msg);
    if (rc == 0) {
        pke_enc(local_ct, pk, msg, expanded + 32);
        memcpy(ct, local_ct, sizeof(local_ct));
        memcpy(ss, expanded, 32);
    }
    pqc_ngcc_rng_clear(&r);
    pqc_secure_clear(msg, sizeof(msg));
    pqc_secure_clear(expanded, sizeof(expanded));
    pqc_secure_clear(local_ct, sizeof(local_ct));
    if (rc != 0) { memset(ct, 0, ctlen); pqc_secure_clear(ss, sslen); }
    return rc == 0 ? 0 : -1;
}
int pqc_dtrulight_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                                const uint8_t *sk, size_t sklen)
{
    if (ss == NULL || ct == NULL || sk == NULL || sslen != 32 || ctlen != 512 || sklen != 864) return -1;
    uint8_t msg[16], expanded[416], expected_ct[512], input[577], fallback[64];
    pke_dec(msg, ct, sk);
    int rc = derive(expanded, sk + 192, msg);
    if (rc != 0) goto cleanup;
    pke_enc(expected_ct, sk + 192, msg, expanded + 32);
    memcpy(input, sk + 192, 33);
    memcpy(input + 33, sk + 832, 32);
    memcpy(input + 65, ct, 512);
    rc = pseudohash(512, input, sizeof(input) * 8, fallback);
    if (rc != 0) goto cleanup;
    pqc_ct_select(expanded, fallback, 32, (uint8_t)(1 ^ pqc_ct_equal(ct, expected_ct, 512)));
    memcpy(ss, expanded, 32);
cleanup:
    pqc_secure_clear(msg, sizeof(msg));
    pqc_secure_clear(expanded, sizeof(expanded));
    pqc_secure_clear(expected_ct, sizeof(expected_ct));
    pqc_secure_clear(input, sizeof(input));
    pqc_secure_clear(fallback, sizeof(fallback));
    if (rc != 0) pqc_secure_clear(ss, sslen);
    return rc == 0 ? 0 : -1;
}
static int keypair(uint8_t *pk, uint8_t *sk)
{ return pqc_dtrulight_keypair_with_rng(pk,640,sk,864,NULL,NULL); }
static int encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{ return pqc_dtrulight_encaps_with_rng(ct,512,ss,32,pk,640,NULL,NULL); }
static int decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{ return pqc_dtrulight_decaps_checked(ss,32,ct,512,sk,864); }
const pqc_kem *pqc_ngcc_dtrulight_algorithm(void)
{
    static const pqc_kem a={"DTRU-Light",640,864,512,32,keypair,encaps,decaps};
    return &a;
}
