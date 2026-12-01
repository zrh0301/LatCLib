/* FLIT128 primary SM3 reference profile, NGCC kem-15. Source/notice: see
 * reference/poly.c. Honest encodings are preserved; length checks, local RNG,
 * bounded rejection and primitive-error propagation are adapter corrections.
 * This experimental candidate has no claim of standardized security. */
#include "internal.h"
#include "reference/decode.h"
#include "poly/poly16.h"
#include "ngcc/rng.h"
#include "ngcc/auxfunc.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>

static int pke_keypair(uint8_t pk[615], uint8_t sk[672], const uint8_t seed[32])
{
    poly f, inv, g, h;
    poly_f1 f1;
    int rc = -1;
    /* Reserve the next distinct byte nonce for g. Never wrap/repeat a stream. */
    for (unsigned nonce = 0; nonce < 255; ++nonce) {
        if (poly_sample(&f, seed, (uint8_t)nonce, 0) != 0) goto cleanup;
        if (!poly_inv_in_F2(&f1, &f)) continue;
        poly_ntt(&f);
        if (poly_baseinv(&inv, &f) != 0) continue;
        if (poly_sample(&g, seed, (uint8_t)(nonce+1), 1) != 0) goto cleanup;
        poly_freeze(&f);
        fp16_poly_encode(sk, f.coeffs, N, 10);
        fp16_poly_encode(sk+640, f1.coeffs, N/2, 1);
        poly_ntt(&g);
        poly_basemul_montgomery(&h, &inv, &g);
        poly_tomont(&h);
        poly_freeze(&h);
        poly_to_bytes(pk, &h);
        rc = 0;
        break;
    }
cleanup:
    pqc_secure_clear(&f, sizeof(f));
    pqc_secure_clear(&inv, sizeof(inv));
    pqc_secure_clear(&g, sizeof(g));
    pqc_secure_clear(&h, sizeof(h));
    pqc_secure_clear(&f1, sizeof(f1));
    return rc;
}
static int pke_enc(uint8_t ct[512], const uint8_t msg[32],
                    const uint8_t pk[615], const uint8_t coins[32])
{
    poly h, r, e, u, v;
    int rc = poly_sample(&r, coins, 0, 0);
    if (rc != 0) goto cleanup;
    rc = poly_sample(&e, coins, 1, 1);
    if (rc != 0) goto cleanup;
    poly_from_bytes(&h, pk);
    poly_ntt(&r);
    poly_basemul_montgomery(&u, &r, &h);
    poly_invntt_tomont(&u);
    poly_add(&u, &u, &e);
    poly_from_msg(&v, msg);
    poly_add(&u, &v, &u);
    poly_compress_and_pack(ct, &u);
cleanup:
    pqc_secure_clear(&h, sizeof(h));
    pqc_secure_clear(&r, sizeof(r));
    pqc_secure_clear(&e, sizeof(e));
    pqc_secure_clear(&u, sizeof(u));
    pqc_secure_clear(&v, sizeof(v));
    return rc;
}
static int pke_dec(uint8_t msg[32], const uint8_t ct[512], const uint8_t sk[672])
{
    poly c, f, u;
    poly_f1 f1;
    fp16_poly_decode(f.coeffs, sk, N, 10);
    fp16_poly_decode(f1.coeffs, sk+640, N/2, 1);
    poly_unpack_and_decompress(&c, ct);
    poly_ntt(&c);
    poly_basemul_montgomery(&u, &f, &c);
    poly_invntt_tomont(&u);
    int rc = poly_decode_to_msg(msg, &u, &f1);
    pqc_secure_clear(&c, sizeof(c));
    pqc_secure_clear(&f, sizeof(f));
    pqc_secure_clear(&u, sizeof(u));
    pqc_secure_clear(&f1, sizeof(f1));
    return rc;
}
int pqc_flit_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                              pqc_rng_func rng, void *ctx)
{
    if (!pk || !sk || pklen != 615 || sklen != 1351) return -1;
    pqc_ngcc_rng r;
    uint8_t seed[32], local_pk[615], local_sk[1351];
    int rc = pqc_ngcc_rng_init(&r, rng, ctx);
    if (rc == 0) rc = pqc_ngcc_rng_bytes(&r, seed, 32);
    if (rc == 0) rc = pke_keypair(local_pk, local_sk, seed);
    if (rc == 0) {
        memcpy(local_sk+672, local_pk, 615);
        rc = sm3hash(256, local_pk, 615*8, local_sk+1287);
    }
    if (rc == 0) rc = pqc_ngcc_rng_bytes(&r, local_sk+1319, 32);
    if (rc == 0) {
        memcpy(pk, local_pk, 615);
        memcpy(sk, local_sk, 1351);
    } else {
        memset(pk, 0, 615);
        pqc_secure_clear(sk, 1351);
    }
    pqc_ngcc_rng_clear(&r);
    pqc_secure_clear(seed, sizeof(seed));
    pqc_secure_clear(local_pk, sizeof(local_pk));
    pqc_secure_clear(local_sk, sizeof(local_sk));
    return rc == 0 ? 0 : -1;
}
int pqc_flit_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                             const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx)
{
    if (!ct || !ss || !pk || ctlen != 512 || sslen != 32 || pklen != 615) return -1;
    pqc_ngcc_rng r;
    uint8_t buf[64], kr[64], local_ct[512], local_ss[32];
    int rc = pqc_ngcc_rng_init(&r, rng, ctx);
    if (rc == 0) rc = pqc_ngcc_rng_bytes(&r, buf, 32);
    if (rc == 0) rc = sm3hash(256, buf, 32*8, buf);
    if (rc == 0) rc = sm3hash(256, pk, 615*8, buf+32);
    if (rc == 0) rc = pseudohash(512, buf, 64*8, kr);
    if (rc == 0) rc = pke_enc(local_ct, buf, pk, kr+32);
    if (rc == 0) rc = sm3hash(256, local_ct, 512*8, kr+32);
    if (rc == 0) rc = pseudoXOF(256, kr, 64*8, local_ss);
    if (rc == 0) {
        memcpy(ct, local_ct, 512);
        memcpy(ss, local_ss, 32);
    } else {
        memset(ct, 0, 512);
        pqc_secure_clear(ss, 32);
    }
    pqc_ngcc_rng_clear(&r);
    pqc_secure_clear(buf, sizeof(buf));
    pqc_secure_clear(kr, sizeof(kr));
    pqc_secure_clear(local_ct, sizeof(local_ct));
    pqc_secure_clear(local_ss, sizeof(local_ss));
    return rc == 0 ? 0 : -1;
}
int pqc_flit_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                            const uint8_t *sk, size_t sklen)
{
    if (!ss || !ct || !sk || sslen != 32 || ctlen != 512 || sklen != 1351) return -1;
    uint8_t buf[64], kr[64], expected[512], local_ss[32];
    int rc = pke_dec(buf, ct, sk);
    if (rc == 0) {
        memcpy(buf+32, sk+1287, 32);
        rc = pseudohash(512, buf, 64*8, kr);
    }
    if (rc == 0) rc = pke_enc(expected, buf, sk+672, kr+32);
    if (rc == 0) {
        uint8_t reject = (uint8_t)(1 ^ pqc_ct_equal(ct, expected, 512));
        pqc_ct_select(kr, sk+1319, 32, reject);
        rc = sm3hash(256, ct, 512*8, kr+32);
    }
    if (rc == 0) rc = pseudoXOF(256, kr, 64*8, local_ss);
    if (rc == 0) memcpy(ss, local_ss, 32);
    else pqc_secure_clear(ss, 32);
    pqc_secure_clear(buf, sizeof(buf));
    pqc_secure_clear(kr, sizeof(kr));
    pqc_secure_clear(expected, sizeof(expected));
    pqc_secure_clear(local_ss, sizeof(local_ss));
    return rc == 0 ? 0 : -1;
}
static int keypair(uint8_t *pk, uint8_t *sk)
{ return pqc_flit_keypair_with_rng(pk,615,sk,1351,NULL,NULL); }
static int encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{ return pqc_flit_encaps_with_rng(ct,512,ss,32,pk,615,NULL,NULL); }
static int decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{ return pqc_flit_decaps_checked(ss,32,ct,512,sk,1351); }
const pqc_kem *pqc_ngcc_flit_algorithm(void)
{
    static const pqc_kem a = {"FLIT128",615,1351,512,32,keypair,encaps,decaps};
    return &a;
}
