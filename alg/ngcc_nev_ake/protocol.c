/* NEV-AKE-R1 ICCS protocol. The submitted formulas and random draw order are
 * retained. Primitive failures are propagated and local secrets are erased.
 * See reference/poly.c for the pinned submission provenance. */
#include "internal.h"
#include "reference/math.h"
#include "util/ct.h"
#include <string.h>

static int owkem_encrypt(uint8_t key[16], uint8_t ct[672],
                         const uint8_t pk[672], const uint8_t coins[16])
{
    poly h, r, m, v;
    int rc = -1;
    pqc_nev_poly_frombytes(&h, pk);
    if (pqc_nev_poly_binomial_dist3(&r, coins, 0) ||
        pqc_nev_poly_binomial_dist3(&m, coins, 1)) goto cleanup;
    pqc_nev_poly_extract(key, &m);
    pqc_nev_poly_ntt(&r); pqc_nev_poly_ntt(&m);
    pqc_nev_poly_mont_mul(&v, &h, &r);
    pqc_nev_poly_add(&v, &v, &m);
    pqc_nev_poly_reduce(&v); pqc_nev_poly_caddq(&v);
    pqc_nev_poly_tobytes(ct, &v);
    rc = 0;
cleanup:
    pqc_secure_clear(&h, sizeof(h)); pqc_secure_clear(&r, sizeof(r));
    pqc_secure_clear(&m, sizeof(m)); pqc_secure_clear(&v, sizeof(v));
    return rc;
}

static int hash_g(uint8_t coins[16], const uint8_t msg[16])
{
    uint8_t buf[17];
    buf[0] = 1; memcpy(buf+1, msg, 16);
    int rc = pseudoXOF(128, buf, sizeof(buf)*8, coins);
    pqc_secure_clear(buf, sizeof(buf));
    return rc;
}

/* Domain 2: mi,mj,kt,idi,idj,M,M'. Domain 3: si,ci,mj,... .
 * Domain 4: sj,mi,cj,... . The different rejection layouts are normative. */
static int hash_key(uint8_t key[16], unsigned domain,
                     const uint8_t *first, const uint8_t *second,
                     const uint8_t *third, const uint8_t kt[16],
                     const uint8_t idi[16], const uint8_t idj[16],
                     const uint8_t m1[1344], const uint8_t m2[1344])
{
    uint8_t buf[3441];
    size_t off = 1;
    buf[0] = (uint8_t)domain;
    memcpy(buf+off, first, 16); off += 16;
    size_t n = domain == 3 ? 672 : 16;
    memcpy(buf+off, second, n); off += n;
    if (domain != 2) {
        n = domain == 4 ? 672 : 16;
        memcpy(buf+off, third, n); off += n;
    }
    memcpy(buf+off, kt, 16); off += 16;
    memcpy(buf+off, idi, 16); off += 16;
    memcpy(buf+off, idj, 16); off += 16;
    memcpy(buf+off, m1, 1344); off += 1344;
    memcpy(buf+off, m2, 1344); off += 1344;
    int rc = pseudoXOF(128, buf, off*8, key);
    pqc_secure_clear(buf, sizeof(buf));
    return rc;
}

static int decrypt_verify(uint8_t msg[16], unsigned *invalid,
                           const uint8_t ct[672], const uint8_t sk[1360])
{
    uint8_t coins[16], expected[672];
    int rc = -1;
    pqc_nev_r1_pke_decrypt(msg, ct, sk);
    if (hash_g(coins, msg) || pqc_nev_r1_pke_encrypt(expected, msg, sk+672, coins)) goto cleanup;
    *invalid = (unsigned)!pqc_ct_equal(expected, ct, 672);
    rc = 0;
cleanup:
    pqc_secure_clear(coins, sizeof(coins));
    pqc_secure_clear(expected, sizeof(expected));
    return rc;
}

int pqc_nev_keypair_with_rng(uint8_t *pk, size_t pkcap, uint8_t *sk, size_t skcap,
                            pqc_rng_func callback, void *ctx)
{
    if (!pk || !sk || pkcap < 672 || skcap < 1360) return -1;
    pqc_ngcc_rng rng;
    uint8_t local_pk[672], local_sk[1360];
    int rc = pqc_ngcc_rng_init(&rng, callback, ctx);
    if (!rc) rc = pqc_nev_r1_pke_keypair(local_pk, local_sk, &rng);
    if (!rc) {
        memcpy(local_sk+672, local_pk, 672);
        rc = pqc_ngcc_rng_bytes(&rng, local_sk+1344, 16);
    }
    if (!rc) { memcpy(pk, local_pk, 672); memcpy(sk, local_sk, 1360); }
    pqc_ngcc_rng_clear(&rng);
    pqc_secure_clear(local_pk, sizeof(local_pk));
    pqc_secure_clear(local_sk, sizeof(local_sk));
    return rc ? -1 : 0;
}

int pqc_nev_pass1(uint8_t m1[1344], uint8_t ephemeral[2032],
                  const uint8_t peer_pk[672], pqc_ngcc_rng *rng)
{
    uint8_t coins[16];
    int rc = -1;
    if (pqc_ngcc_rng_bytes(rng, ephemeral+1344, 16) ||
        hash_g(coins, ephemeral+1344) ||
        pqc_nev_r1_pke_encrypt(m1, ephemeral+1344, peer_pk, coins)) goto cleanup;
    memcpy(ephemeral+1360, m1, 672);
    if (pqc_nev_r1_pke_keypair(ephemeral, ephemeral+672, rng)) goto cleanup;
    memcpy(m1+672, ephemeral, 672);
    rc = 0;
cleanup:
    pqc_secure_clear(coins, sizeof(coins));
    return rc;
}

int pqc_nev_pass2(uint8_t m2[1344], uint8_t key[16],
                  const uint8_t own_sk[1360], const uint8_t peer_pk[672],
                  const uint8_t m1[1344], const uint8_t idi[16],
                  const uint8_t idj[16], pqc_ngcc_rng *rng)
{
    uint8_t mi[16], mj[16], coins[16], kt[16], rt[16], good[16], bad[16];
    unsigned invalid = 1;
    int rc = -1;
    if (pqc_ngcc_rng_bytes(rng, mi, 16) || hash_g(coins, mi) ||
        pqc_nev_r1_pke_encrypt(m2, mi, peer_pk, coins) ||
        pqc_ngcc_rng_bytes(rng, rt, 16) ||
        owkem_encrypt(kt, m2+672, m1+672, rt) ||
        decrypt_verify(mj, &invalid, m1, own_sk) ||
        hash_key(good, 2, mi, mj, NULL, kt, idi, idj, m1, m2) ||
        hash_key(bad, 4, own_sk+1344, mi, m1, kt, idi, idj, m1, m2)) goto cleanup;
    memcpy(key, good, 16); pqc_ct_select(key, bad, 16, (uint8_t)invalid);
    rc = 0;
cleanup:
    pqc_secure_clear(mi, sizeof(mi)); pqc_secure_clear(mj, sizeof(mj));
    pqc_secure_clear(coins, sizeof(coins)); pqc_secure_clear(kt, sizeof(kt));
    pqc_secure_clear(rt, sizeof(rt)); pqc_secure_clear(good, sizeof(good));
    pqc_secure_clear(bad, sizeof(bad));
    return rc;
}

int pqc_nev_finish(uint8_t key[16], const uint8_t own_sk[1360],
                   const uint8_t ephemeral[2032], const uint8_t m2[1344],
                   const uint8_t idi[16], const uint8_t idj[16])
{
    uint8_t m1[1344], mi[16], kt[16], good[16], bad[16];
    unsigned invalid = 1;
    int rc = -1;
    memcpy(m1, ephemeral+1360, 672); memcpy(m1+672, ephemeral, 672);
    if (decrypt_verify(mi, &invalid, m2, own_sk)) goto cleanup;
    pqc_nev_r1_pke_decrypt(kt, m2+672, ephemeral+672);
    if (hash_key(good, 2, mi, ephemeral+1344, NULL, kt, idi, idj, m1, m2) ||
        hash_key(bad, 3, own_sk+1344, m2, ephemeral+1344, kt, idi, idj, m1, m2)) goto cleanup;
    memcpy(key, good, 16); pqc_ct_select(key, bad, 16, (uint8_t)invalid);
    rc = 0;
cleanup:
    pqc_secure_clear(m1, sizeof(m1)); pqc_secure_clear(mi, sizeof(mi));
    pqc_secure_clear(kt, sizeof(kt)); pqc_secure_clear(good, sizeof(good));
    pqc_secure_clear(bad, sizeof(bad));
    return rc;
}
