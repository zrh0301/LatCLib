/* Shared q1409/n512 NEV family arithmetic, derived from the selected
 * NGCC submission mirrored at ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * The submitted source contains no independent algorithm license grant.
 * Original source and hashes are recorded outside the repository. */
#include "ngcc/nev_r1.h"
#include "ngcc/auxfunc.h"
#include "poly/poly16.h"
#include "util/secure_clear.h"
#include <string.h>
void pqc_nev_r1_poly_add_vinv(pqc_q1409_poly *f) {
 const uint16_t qdiv2 = (1409 + 1) / 2;
 f->coeffs[0] += qdiv2;
 f->coeffs[64 / 2] += qdiv2;
 f->coeffs[64 / 4] += qdiv2;
 f->coeffs[64 * 3 / 4] += qdiv2;
}

void pqc_nev_r1_poly_extract(uint8_t *key, pqc_q1409_poly *m) {
 uint16_t t;
 int p0,p1;
 for (int i = 0; i < 512 / 64; ++i) {
  for (int j = 0; j < 2; ++j) {
   key[2 * i + j] = 0;
   p0 = 64 * i + 8 * j;
   for (int k = 0; k < 8; ++k) {
    p1 = p0 + k;
    t = m->coeffs[p1] + m->coeffs[p1 + 16]+ m->coeffs[p1 + 32] + m->coeffs[p1 + 48];
    t &= 1;
    key[2 * i + j] ^= t << k;
   }
  }
 }
}



static inline void pqc_nev_encode16(uint8_t* buf, const int16_t x[16]) {
 uint32_t t[8];
 for (int i = 0; i < 8; ++i) {
  t[i] = x[2*i+1];
  t[i] = t[i] * 1409 + x[2*i];
 }
 buf[0] = t[0] & 0xff;
 buf[1] = (t[0] >> 8) & 0xff;
 buf[2] = ((t[0] >> 16) & 0xff) | ((t[1] << 5) & 0xff);
 buf[3] = (t[1] >> 3) & 0xff;
 buf[4] = (t[1] >> 11) & 0xff;
 buf[5] = ((t[1] >> 19) & 0xff) | ((t[2] << 2) & 0xff);
 buf[6] = (t[2] >> 6) & 0xff;
 buf[7] = ((t[2] >> 14) & 0xff) | ((t[3] << 7) & 0xff);
 buf[8] = (t[3] >> 1) & 0xff;
 buf[9] = (t[3] >> 9) & 0xff;
 buf[10] = ((t[3] >> 17) & 0xff) | ((t[4] << 4) & 0xff);
 buf[11] = (t[4] >> 4) & 0xff;
 buf[12] = (t[4] >> 12) & 0xff;
 buf[13] = ((t[4] >> 20) & 0xff) | ((t[5] << 1) & 0xff);
 buf[14] = (t[5] >> 7) & 0xff;
 buf[15] = ((t[5] >> 15) & 0xff) | ((t[6] << 6) & 0xff);
 buf[16] = (t[6] >> 2) & 0xff;
 buf[17] = (t[6] >> 10) & 0xff;
 buf[18] = ((t[6] >> 18) & 0xff) | ((t[7] << 3) & 0xff);
 buf[19] = (t[7] >> 5) & 0xff;
 buf[20] = (t[7] >> 13) & 0xff;
}

static inline void pqc_nev_decode16(int16_t* x, const uint8_t* buf) {
 uint32_t t[8];
 t[0] = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)(buf[2] & 0x1f) << 16);
 t[1] = ((uint32_t)buf[2] >> 5) | ((uint32_t)buf[3] << 3) | ((uint32_t)buf[4] << 11) | ((uint32_t)(buf[5] & 0x03) << 19);
 t[2] = ((uint32_t)buf[5] >> 2) | ((uint32_t)buf[6] << 6) | ((uint32_t)(buf[7] & 0x7f) << 14);
 t[3] = ((uint32_t)buf[7] >> 7) | ((uint32_t)buf[8] << 1) | ((uint32_t)buf[9] << 9) | ((uint32_t)(buf[10] & 0x0f) << 17);
 t[4] = ((uint32_t)buf[10] >> 4) | ((uint32_t)buf[11] << 4) | ((uint32_t)buf[12] << 12) | ((uint32_t)(buf[13] & 0x01) << 20);
 t[5] = ((uint32_t)buf[13] >> 1) | ((uint32_t)buf[14] << 7) | ((uint32_t)(buf[15] & 0x3f) << 15);
 t[6] = ((uint32_t)buf[15] >> 6) | ((uint32_t)buf[16] << 2) | ((uint32_t)buf[17] << 10) | ((uint32_t)(buf[18] & 0x07) << 18);
 t[7] = ((uint32_t)buf[18] >> 3) | ((uint32_t)buf[19] << 5) | ((uint32_t)buf[20] << 13);
 for (int i = 0; i < 8; ++i) {
  x[2*i+1] = ((uint64_t)t[i] * 3048238) >> 32;
  x[2*i] = t[i] - x[2*i+1] * 1409;
 }
}

void pqc_nev_r1_poly_tobytes(uint8_t* r, const pqc_q1409_poly* a)
{
 int i;
 for (i = 0; i < 512 / 16; i++)
  pqc_nev_encode16(&r[21 * i], &a->coeffs[16 * i]);
}

void pqc_nev_r1_poly_frombytes(pqc_q1409_poly* r, const uint8_t* a)
{
 int i;
 for (i = 0; i < 512 / 16; i++)
  pqc_nev_decode16(&r->coeffs[16 * i], &a[21 * i]);
}

static uint16_t pqc_nev_flipabs(int16_t x)
{
 int16_t r, m;
 r = pqc_q1409_caddq_scalar(x);
 r = r - 1409 / 2;
 m = r >> 15;
 return (r + m) ^ m;
}

void pqc_nev_r1_poly_tomsg(uint8_t msg[16], const pqc_q1409_poly* x)
{
 int16_t i, j, k;
 uint16_t t;
 for (i = 0; i < 16/2; i++)
 {
  for (j = 0; j < 2; j++)
  {
   msg[2 * i + j] = 0;
   for (k = 0; k < 8; k++)
   {
    t = pqc_nev_flipabs(x->coeffs[64 * i + 8 * j + k]);
    t += pqc_nev_flipabs(x->coeffs[64 * i + 8 * j + k + 16]);
    t += pqc_nev_flipabs(x->coeffs[64 * i + 8 * j + k + 32]);
    t += pqc_nev_flipabs(x->coeffs[64 * i + 8 * j + k + 48]);
    t = (t - 1409);
    t >>= 15;
    msg[2 * i + j] |= t << k;
   }
  }
 }
}

/* Canonical base-q encoding rejects aliases before they become credentials. */
int pqc_nev_r1_poly_canonical(const uint8_t encoded[672])
{
    pqc_q1409_poly a;
    uint32_t bad = 0;
    pqc_nev_r1_poly_frombytes(&a, encoded);
    for (unsigned i=0; i<512; ++i)
        bad |= (uint32_t)((uint16_t)a.coeffs[i] >= 1409);
    pqc_secure_clear(&a, sizeof(a));
    return bad == 0;
}



void pqc_nev_r1_cbd1(int16_t *r,const uint8_t *buf)
{ fp16_poly_cbd(r,512,buf,1); }
void pqc_nev_r1_cbd2(int16_t *r,const uint8_t *buf)
{ fp16_poly_cbd(r,512,buf,2); }

void pqc_nev_r1_cbd3(int16_t r[512], const uint8_t* buf)
{
 int16_t t[512];
 int i;
 pqc_nev_r1_cbd1(r, buf);
 pqc_nev_r1_cbd2(t, buf + 512/4);
 for (i = 0; i < 512; i++)
  r[i] = r[i] + t[i];
 pqc_secure_clear(t, sizeof(t));
}

int pqc_nev_r1_poly_binomial_dist3(pqc_q1409_poly *r, const uint8_t seed[16], uint8_t nonce)
{
 uint8_t buf[512 / 2 + 512 / 4];
 uint8_t extseed[16 + 1];
 int i;
 for (i = 0; i < 16; i++)
  extseed[i] = seed[i];
 extseed[16] = nonce;
 int rc = pseudoXOF(sizeof(buf)*8, extseed, sizeof(extseed)*8, buf);
 if (!rc) pqc_nev_r1_cbd3(r->coeffs, buf);
 pqc_secure_clear(buf, sizeof(buf));
 pqc_secure_clear(extseed, sizeof(extseed));
 return rc;
}

int pqc_nev_r1_get_noisem_cbd3(pqc_q1409_poly *r, const uint8_t msg[16], const uint8_t seed[16], uint8_t nonce) {
 uint8_t buf[24 * 16];
 uint8_t extseed[16 + 1];
 int i, j, k;
 int16_t a, b;
 for (i = 0; i < 16; i++)
  extseed[i] = seed[i];
 extseed[16] = nonce;
 int rc = pseudoXOF(23*16*8, extseed, sizeof(extseed)*8, buf+16);
 if (rc) goto cleanup;
 for (i = 0; i < 16; i++)
 {
  buf[i] = msg[i];
  for (j = 1; j < 24; j++)
   buf[i] ^= buf[16 * j + i];
 }
 for (i = 0; i < 16/2; i++)
 {
  for (j = 0; j < 2; j++)
   for (k = 0; k < 8; k++)
   {
    a = (buf[2 * i + j] >> k) & 0x01;
    a += (buf[16 + 2 * i + j] >> k) & 0x01;
    a += (buf[2 * 16 + 2 * i + j] >> k) & 0x1;
    b = (buf[3 * 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[4* 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[5* 16 + 2 * i + j] >> k) & 0x1;
    r->coeffs[64 * i + 8 * j + k] = a - b;
    a = (buf[6* 16 + 2 * i + j] >> k) & 0x1;
    a += (buf[7* 16 + 2 * i + j] >> k) & 0x1;
    a += (buf[8* 16 + 2 * i + j] >> k) & 0x1;
    b = (buf[9* 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[10* 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[11* 16 + 2 * i + j] >> k) & 0x1;
    r->coeffs[64 * i + 16 + 8 * j + k] = a - b;
    a = (buf[12* 16 + 2 * i + j] >> k) & 0x1;
    a += (buf[13* 16 + 2 * i + j] >> k) & 0x1;
    a += (buf[14* 16 + 2 * i + j] >> k) & 0x1;
    b = (buf[15* 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[16* 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[17* 16 + 2 * i + j] >> k) & 0x1;
    r->coeffs[64 * i + 32 + 8 * j + k] = a - b;
    a = (buf[18* 16 + 2 * i + j] >> k) & 0x1;
    a += (buf[19* 16 + 2 * i + j] >> k) & 0x1;
    a += (buf[20* 16 + 2 * i + j] >> k) & 0x1;
    b = (buf[21* 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[22* 16 + 2 * i + j] >> k) & 0x1;
    b += (buf[23* 16 + 2 * i + j] >> k) & 0x1;
    r->coeffs[64 * i + 48 + 8 * j + k] = a - b;
   }
 }
cleanup:
 pqc_secure_clear(buf, sizeof(buf));
 pqc_secure_clear(extseed, sizeof(extseed));
 return rc;
}
int pqc_nev_r1_pke_keypair(uint8_t pk[672], uint8_t sk[672], pqc_ngcc_rng *rng)
{
    pqc_q1409_poly f, g, inverse, h;
    uint8_t seed[16];
    unsigned nonce = 0;
    int rc = -1, found = 0;
    if (pqc_ngcc_rng_bytes(rng, seed, 16) ||
        pseudoXOF(128, seed, 128, seed)) goto cleanup;
    /* f and g share the submitted one-byte nonce stream. Never wrap it. */
    while (nonce < 256) {
        if (pqc_nev_r1_poly_binomial_dist3(&f, seed, (uint8_t)nonce++)) goto cleanup;
        pqc_nev_r1_poly_add_vinv(&f);
        pqc_q1409_ntt512(&f);
        if (pqc_q1409_mont2_inverse(&inverse, &f)) { found = 1; break; }
    }
    if (!found) goto cleanup;
    found = 0;
    while (nonce < 256) {
        if (pqc_nev_r1_poly_binomial_dist3(&g, seed, (uint8_t)nonce++)) goto cleanup;
        pqc_q1409_ntt512(&g);
        if (pqc_q1409_mont2_inverse_judge(&g)) { found = 1; break; }
    }
    if (!found) goto cleanup;
    pqc_q1409_mont_mul(&h, &inverse, &g);
    pqc_q1409_reduce(&h);
    pqc_q1409_caddq(&h);
    pqc_q1409_caddq(&f);
    pqc_nev_r1_poly_tobytes(pk, &h);
    pqc_nev_r1_poly_tobytes(sk, &f);
    rc = 0;
cleanup:
    pqc_secure_clear(seed, sizeof(seed));
    pqc_secure_clear(&f, sizeof(f)); pqc_secure_clear(&g, sizeof(g));
    pqc_secure_clear(&inverse, sizeof(inverse)); pqc_secure_clear(&h, sizeof(h));
    return rc;
}

int pqc_nev_r1_pke_encrypt(uint8_t ct[672], const uint8_t msg[16],
                       const uint8_t pk[672], const uint8_t coins[16])
{
    pqc_q1409_poly h, r, e, v;
    int rc = -1;
    pqc_nev_r1_poly_frombytes(&h, pk);
    if (pqc_nev_r1_poly_binomial_dist3(&r, coins, 0) ||
        pqc_nev_r1_get_noisem_cbd3(&e, msg, coins, 1)) goto cleanup;
    pqc_q1409_ntt512(&r); pqc_q1409_ntt512(&e);
    pqc_q1409_mont_mul(&v, &h, &r);
    pqc_q1409_add(&v, &v, &e);
    pqc_q1409_reduce(&v); pqc_q1409_caddq(&v);
    pqc_nev_r1_poly_tobytes(ct, &v);
    rc = 0;
cleanup:
    pqc_secure_clear(&h, sizeof(h)); pqc_secure_clear(&r, sizeof(r));
    pqc_secure_clear(&e, sizeof(e)); pqc_secure_clear(&v, sizeof(v));
    return rc;
}

void pqc_nev_r1_pke_decrypt(uint8_t msg[16], const uint8_t ct[672], const uint8_t sk[672])
{
    pqc_q1409_poly f, v, t;
    pqc_nev_r1_poly_frombytes(&f, sk); pqc_nev_r1_poly_frombytes(&v, ct);
    pqc_q1409_mont_mul(&t, &f, &v);
    pqc_q1409_reduce(&t); pqc_q1409_invntt512(&t);
    pqc_nev_r1_poly_tomsg(msg, &t);
    pqc_secure_clear(&f, sizeof(f)); pqc_secure_clear(&v, sizeof(v));
    pqc_secure_clear(&t, sizeof(t));
}

