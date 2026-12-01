/* NTRE-128, NGCC kem-27; ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043, Reference_Implementation/NTRE-128.
 * Algorithm 13 specifies explicit rejection, not an implicit fallback secret.
 * Only 128 is enabled: the reported 512-bit seed shortfall does not apply here.
 * Repairs kem-27-2 and propagates RNG/hash failures. This is not a security proof
 * or a complete side-channel assessment. */
#include "internal.h"
#include "reference/poly.h"
#include "reference/symmetric.h"
#include "ngcc/drng.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>

typedef struct {
    pqc_rng_func callback;
    void *ctx;
    DRNG_ctx drng;
} random_source;

static int drng_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx, out, (unsigned long long)n * 8); }

static int random_start(random_source *source, pqc_rng_func rng, void *ctx)
{
    source->callback = rng;
    source->ctx = ctx;
    if (rng != NULL) return 0;
    uint8_t seed[32];
    int rc = pqc_randombytes(seed, sizeof(seed), NULL, NULL);
    if (rc == 0) rc = init_random_number(&source->drng, seed, sizeof(seed));
    pqc_secure_clear(seed, sizeof(seed));
    source->callback = drng_bytes;
    source->ctx = &source->drng;
    return rc;
}

static int sample_small(poly *out, random_source *source, int is_f)
{
    uint8_t seed[NTRE_SYMBYTES], buf[NTRE_SAMPLEBYTES];
    poly small;
    int rc = pqc_randombytes(seed, sizeof(seed), source->callback, source->ctx);
    if (rc == 0) rc = sample_psi1(buf, seed);
    if (rc == 0) {
        poly_cbd1(&small, buf);
        /* is_f is the public distinction between the two key components. */
        if (is_f) poly_double_add_one(out, &small);
        else poly_double(out, &small);
        poly_ntt(out);
    }
    pqc_secure_clear(seed, sizeof(seed));
    pqc_secure_clear(buf, sizeof(buf));
    pqc_secure_clear(&small, sizeof(small));
    return rc;
}

static void cpapke_enc(uint8_t c[NTRE_POLYBYTES], const uint8_t pk[NTRE_PUBLICKEYBYTES],
                       const uint8_t msg[NTRE_MSGBYTES], const uint8_t rho[NTRE_RHOBYTES])
{
    poly hhat, rhat, ehat, cthat;
    poly_frombytes(&hhat, pk);
    poly_cbd1(&rhat, rho);
    poly_ntt(&rhat);
    poly_cbd1_prime(&ehat, msg, rho + NTRE_SAMPLEBYTES);
    poly_ntt(&ehat);
    poly_basemul_add(&cthat, &hhat, &rhat, &ehat);
    poly_tobytes(c, &cthat);
    pqc_secure_clear(&hhat, sizeof(hhat));
    pqc_secure_clear(&rhat, sizeof(rhat));
    pqc_secure_clear(&ehat, sizeof(ehat));
    pqc_secure_clear(&cthat, sizeof(cthat));
}

static void cpapke_dec(uint8_t msg[NTRE_MSGBYTES], const uint8_t sk_f[NTRE_POLYBYTES],
                       const uint8_t c[NTRE_POLYBYTES])
{
    poly fhat, cthat, m;
    poly_frombytes(&fhat, sk_f);
    poly_frombytes(&cthat, c);
    poly_basemul(&m, &cthat, &fhat);
    poly_invntt(&m);
    poly_msg_mod2_to_bytes(msg, &m);
    pqc_secure_clear(&fhat, sizeof(fhat));
    pqc_secure_clear(&cthat, sizeof(cthat));
    pqc_secure_clear(&m, sizeof(m));
}

int pqc_ntre_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                              pqc_rng_func rng, void *ctx)
{
    if (pk == NULL || sk == NULL || pklen != PQC_NTRE_PK_BYTES || sklen != PQC_NTRE_SK_BYTES)
        return -1;
    random_source source;
    poly fhat, finv, ghat, hhat;
    int rc = random_start(&source, rng, ctx);
    if (rc != 0) goto cleanup;
    do {
        /* A failed sampler must not be confused with a noninvertible f. */
        rc = sample_small(&fhat, &source, 1);
        if (rc != 0) goto cleanup;
    } while (poly_baseinv(&finv, &fhat));
    rc = sample_small(&ghat, &source, 0);
    if (rc != 0) goto cleanup;
    poly_basemul(&hhat, &ghat, &finv);
    poly_tobytes(pk, &hhat);
    poly_tobytes(sk, &fhat);
    memcpy(sk + NTRE_POLYBYTES, pk, NTRE_PUBLICKEYBYTES);
    rc = hash_G(sk + NTRE_POLYBYTES + NTRE_PUBLICKEYBYTES, pk);
cleanup:
    pqc_secure_clear(&source, sizeof(source));
    pqc_secure_clear(&fhat, sizeof(fhat));
    pqc_secure_clear(&finv, sizeof(finv));
    pqc_secure_clear(&ghat, sizeof(ghat));
    pqc_secure_clear(&hhat, sizeof(hhat));
    if (rc != 0) { memset(pk, 0, pklen); pqc_secure_clear(sk, sklen); }
    return rc;
}

int pqc_ntre_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                             const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx)
{
    if (pk == NULL || ct == NULL || ss == NULL || pklen != PQC_NTRE_PK_BYTES ||
        ctlen != PQC_NTRE_CT_BYTES || sslen != PQC_NTRE_SS_BYTES) return -1;
    random_source source;
    uint8_t r[NTRE_RBYTES], g_pk[NTRE_GBYTES], out_h[HASH_H_OUTBYTES];
    uint8_t mask[NTRE_RBYTES], msg[NTRE_MSGBYTES];
    int rc = random_start(&source, rng, ctx);
    if (rc != 0) goto cleanup;
    rc = pqc_randombytes(r, sizeof(r), source.callback, source.ctx);
    if (rc != 0) goto cleanup;
    rc = hash_G(g_pk, pk);
    if (rc != 0) goto cleanup;
    rc = hash_H(out_h, r, g_pk);
    if (rc != 0) goto cleanup;
    rc = hash_F(mask, out_h);
    if (rc != 0) goto cleanup;
    memcpy(msg, out_h, NTRE_M1BYTES);
    for (size_t i = 0; i < NTRE_RBYTES; ++i)
        msg[NTRE_M1BYTES + i] = (uint8_t)(r[i] ^ mask[i]);
    cpapke_enc(ct, pk, msg, out_h + NTRE_M1BYTES);
    memcpy(ss, out_h + NTRE_M1BYTES + NTRE_RHOBYTES, NTRE_SSBYTES);
cleanup:
    pqc_secure_clear(&source, sizeof(source));
    pqc_secure_clear(r, sizeof(r));
    pqc_secure_clear(g_pk, sizeof(g_pk));
    pqc_secure_clear(out_h, sizeof(out_h));
    pqc_secure_clear(mask, sizeof(mask));
    pqc_secure_clear(msg, sizeof(msg));
    if (rc != 0) { memset(ct, 0, ctlen); pqc_secure_clear(ss, sslen); }
    return rc;
}

int pqc_ntre_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                            const uint8_t *sk, size_t sklen)
{
    if (ss == NULL || ct == NULL || sk == NULL || sslen != PQC_NTRE_SS_BYTES ||
        ctlen != PQC_NTRE_CT_BYTES || sklen != PQC_NTRE_SK_BYTES) return -1;
    uint8_t msg[NTRE_MSGBYTES], r[NTRE_RBYTES], out_h[HASH_H_OUTBYTES];
    uint8_t mask[NTRE_RBYTES], ct_check[NTRE_CIPHERTEXTBYTES];
    int valid, rc;
    cpapke_dec(msg, sk, ct);
    rc = hash_F(mask, msg);
    if (rc != 0) goto cleanup;
    for (size_t i = 0; i < NTRE_RBYTES; ++i)
        r[i] = (uint8_t)(msg[NTRE_M1BYTES + i] ^ mask[i]);
    rc = hash_H(out_h, r, sk + NTRE_POLYBYTES + NTRE_PUBLICKEYBYTES);
    if (rc != 0) goto cleanup;
    valid = pqc_ct_equal(msg, out_h, NTRE_M1BYTES);
    cpapke_enc(ct_check, sk + NTRE_POLYBYTES, msg, out_h + NTRE_M1BYTES);
    valid &= pqc_ct_equal(ct, ct_check, NTRE_CIPHERTEXTBYTES);
    memset(ss, 0, sslen);
    pqc_ct_select(ss, out_h + NTRE_M1BYTES + NTRE_RHOBYTES, sslen, (uint8_t)valid);
    rc = valid - 1; /* NTRE's specified explicit rejection. */
cleanup:
    pqc_secure_clear(msg, sizeof(msg));
    pqc_secure_clear(r, sizeof(r));
    pqc_secure_clear(out_h, sizeof(out_h));
    pqc_secure_clear(mask, sizeof(mask));
    pqc_secure_clear(ct_check, sizeof(ct_check));
    if (rc != 0) pqc_secure_clear(ss, sslen);
    return rc;
}

static int keypair(uint8_t *pk, uint8_t *sk)
{ return pqc_ntre_keypair_with_rng(pk,972,sk,1976,NULL,NULL); }
static int encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{ return pqc_ntre_encaps_with_rng(ct,972,ss,64,pk,972,NULL,NULL); }
static int decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{ return pqc_ntre_decaps_checked(ss,64,ct,972,sk,1976); }
const pqc_kem *pqc_ngcc_ntre_algorithm(void)
{
    static const pqc_kem algorithm = {"NTRE-128",972,1976,972,64,keypair,encaps,decaps};
    return &algorithm;
}
