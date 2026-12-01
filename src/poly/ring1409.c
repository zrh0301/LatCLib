/* Shared q1409/n512 NEV family arithmetic, derived from the selected
 * NGCC submission mirrored at ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * The submitted source contains no independent algorithm license grant.
 * Original source and hashes are recorded outside the repository. */
#include "poly/ring1409.h"
#include "util/secure_clear.h"
#include <string.h>



static const int16_t zetas[64] = {
 -687, -544, -284, -149, 551, -341, 599, 220,
 -22, -81, 196, -175, 354, -618, -592, 126,
 -32, -374, 157, 514, 643, 382, 676, -201,
 161, -496, 487, 320, -285, -601, -407, 615,
 -337, -152, -328, -311, 299, -116, -102, 393,
 -462, -292, -111, 552, 389, -297, 249, -172,
 -672, 600, 479, -478, -587, -432, 106, 6,
 563, -553, 364, -325, -349, 60, -93, 234
};
void pqc_q1409_ntt64(int16_t *a) {
 unsigned int len, start, j, k;
 int16_t t, zeta;
 k = 1;
 for (len = 32; len > 0; len >>= 1) {
  for (start = 0; start < 64; start = j + len) {
   zeta = zetas[k++];
   for (j = start; j < start + len; j++) {
    t = pqc_q1409_fqmul(zeta, a[j + len]);
    a[j + len] = a[j] - t;
    a[j] = a[j] + t;
   }
  }
 }
 for (int i = 0; i < 64; i++)
  a[i] = pqc_q1409_barrett_reduce(a[i]);
}

void pqc_q1409_invntt64(int16_t *a) {
 unsigned int start, len, j, k;
 int16_t t, zeta;
 const int16_t f = 1012;
 k = 64;
 for (len = 1; len < 64; len <<= 1) {
  for (start = 0; start < 64; start = j + len) {
   zeta = zetas[--k];
   for (j = start; j < start + len; j++) {
    t = a[j];
    a[j] = pqc_q1409_barrett_reduce(t + a[j + len]);
    a[j + len] = a[j + len] - t;
    a[j + len] = pqc_q1409_fqmul(zeta, a[j + len]);
   }
  }
 }
 for (j = 0; j < 64; j++) {
  a[j] = pqc_q1409_fqmul(a[j], f);
 }
}



static const int16_t NTT_Y[64] = {-337,337,-152,152,-328,328,-311,311,299,-299,-116,116,-102,102,393,-393,-462,462,-292,292,-111,111,552,-552,389,-389,-297,297,249,-249,-172,172,-672,672,600,-600,479,-479,-478,478,-587,587,-432,432,106,-106,6,-6,563,-563,-553,553,364,-364,-325,325,-349,349,60,-60,-93,93,234,-234};
int16_t pqc_q1409_mont2_inv(int16_t a)
{
    int16_t y0, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13;
    y0 = pqc_q1409_fqmul(a, a);
    y1 = pqc_q1409_fqmul(y0, y0);
    y2 = pqc_q1409_fqmul(y1, y1);
    y3 = pqc_q1409_fqmul(y2, y2);
    y4 = pqc_q1409_fqmul(y3, y3);
    y5 = pqc_q1409_fqmul(y4, y4);
    y6 = pqc_q1409_fqmul(y5, y5);
    y7 = pqc_q1409_fqmul(y5, y6);
    y8 = pqc_q1409_fqmul(y7, y2);
    y9 = pqc_q1409_fqmul(y8, a);
    y10 = pqc_q1409_fqmul(y9, y9);
    y11 = pqc_q1409_fqmul(y10, y10);
    y12 = pqc_q1409_fqmul(y10, y11);
    y13 = pqc_q1409_fqmul(y12, y9);
    return y13;
}

static inline int pqc_nev_batch_mont2_inv(int16_t *r, const int16_t *a)
{
 int i;
 int16_t acc, tmp;
 r[0] = a[0];
 for (i = 1; i < 64; i++)
  r[i] = pqc_q1409_fqmul(r[i - 1], a[i]);
 if (r[64 - 1] == 0)
  return 0;
 acc = pqc_q1409_mont2_inv(r[64 - 1]);
 for (i = 64 - 1; i > 0; i--)
 {
  tmp = pqc_q1409_fqmul(acc, r[i - 1]);
  acc = pqc_q1409_fqmul(acc, a[i]);
  r[i] = tmp;
 }
 r[0] = acc;
 return 1;
}

void pqc_q1409_caddq(pqc_q1409_poly *r)
{
 int i;
 for (i = 0; i < 512; i++)
  r->coeffs[i] = pqc_q1409_caddq_scalar(r->coeffs[i]);
}

void pqc_q1409_reduce(pqc_q1409_poly *r)
{
 int i;
 for (i = 0; i < 512; i++)
  r->coeffs[i] = pqc_q1409_barrett_reduce(r->coeffs[i]);
}

void pqc_q1409_add(pqc_q1409_poly *r, const pqc_q1409_poly *a, const pqc_q1409_poly *b)
{
 int i;
 for (i = 0; i < 512; i++)
  r->coeffs[i] = a->coeffs[i] + b->coeffs[i];
}

void pqc_q1409_ntt512(pqc_q1409_poly *r)
{
 int i = 0;
 for (i = 0; i < 512 / 64; i++)
  pqc_q1409_ntt64(&r->coeffs[i*64]);
}

void pqc_q1409_invntt512(pqc_q1409_poly *r)
{
 int i = 0;
 for (i = 0; i < 512 / 64; i++)
  pqc_q1409_invntt64(&r->coeffs[i*64]);
}

static inline void pqc_nev_mont_mul4(int16_t* r, const int16_t* a, const int16_t* b)
{
 int32_t t[14];
 int i, j;
 for (i = 0; i < 64; i++)
 {
  for (j = 0; j < 4; j++)
   t[j] = a[j * 64 + i];
  for (j = 0; j < 4; j++)
   t[4 + j] = b[j * 64 + i];
  t[8] = pqc_q1409_montgomery_reduce(t[0] * t[4]);
  t[9] = pqc_q1409_montgomery_reduce((t[0] + t[1]) * (t[4] + t[5]));
  t[10] = pqc_q1409_montgomery_reduce(t[1] * t[5]);
  t[9] = t[9] - t[8] - t[10];
  t[11] = pqc_q1409_montgomery_reduce(t[2] * t[6]);
  t[12] = pqc_q1409_montgomery_reduce((t[2] + t[3]) * (t[6] + t[7]));
  t[13] = pqc_q1409_montgomery_reduce(t[3] * t[7]);
  t[12] = t[12] - t[11] - t[13];
  t[0] = t[0] + t[2];
  t[1] = t[1] + t[3];
  t[2] = t[4] + t[6];
  t[3] = t[5] + t[7];
  t[4] = pqc_q1409_montgomery_reduce(t[0] * t[2]);
  t[5] = pqc_q1409_montgomery_reduce((t[0] + t[1]) * (t[2] + t[3]));
  t[6] = pqc_q1409_montgomery_reduce(t[1] * t[3]);
  t[5] = t[5] - t[4] - t[6];
  t[4] = t[4] - t[8] - t[11];
  t[5] = t[5] - t[9] - t[12];
  t[6] = t[6] - t[10] - t[13];
  r[i] = t[8];
  r[64 + i] = t[9];
  r[2 * 64 + i] = t[4] + t[10];
  r[3 * 64 + i] = t[5];
  r[4 * 64 + i] = t[6] + t[11];
  r[5 * 64 + i] = t[12];
  r[6 * 64 + i] = t[13];
 }
 pqc_secure_clear(t, sizeof(t));
}

static inline void pqc_nev_mont_square4(int16_t* r, const int16_t* a)
{
 int32_t t[12];
 int i, j;
 for (i = 0; i < 64; i++)
 {
  for (j = 0; j < 4; j++)
   t[j] = a[j * 64 + i];
  t[4] = pqc_q1409_montgomery_reduce(t[0] * t[0]);
  t[6] = pqc_q1409_montgomery_reduce(t[1] * t[1]);
  t[0] = t[0] * 2;
  t[5] = pqc_q1409_montgomery_reduce(t[0] * t[1]);
  t[1] = t[1] * 2;
  t[9] = pqc_q1409_montgomery_reduce(t[0] * t[2]);
  t[7] = pqc_q1409_montgomery_reduce((t[0] + t[1]) * (t[2] + t[3]));
  t[8] = pqc_q1409_montgomery_reduce(t[1] * t[3]);
  t[7] = t[7] - t[8] - t[9];
  t[6] = t[6] + t[9];
  t[11] = pqc_q1409_montgomery_reduce(t[2] * t[2]);
  t[9] = pqc_q1409_montgomery_reduce(2 * t[2] * t[3]);
  t[10] = pqc_q1409_montgomery_reduce(t[3] * t[3]);
  t[8] = t[8] + t[11];
  for (j = 0; j < 7; j++)
   r[j * 64 + i] = t[4 + j];
 }
 pqc_secure_clear(t, sizeof(t));
}

static inline int pqc_nev_mont2_inverse4(int16_t* r, const int16_t* a)
{
 int32_t t[8];
 int16_t s;
 int16_t a2_0[64];
 int16_t a2_1[64];
 int16_t s_arr[64];
 int16_t s_inv[64];
 int i, j;
 for (i = 0; i < 64; i++)
 {
  for (j = 0; j < 4; j++)
   t[j] = a[j * 64 + i];
  t[4] = pqc_q1409_montgomery_reduce(2 * t[1] * t[3]);
  t[5] = pqc_q1409_montgomery_reduce(t[2] * t[2]);
  t[4] = t[5] - t[4];
  t[4] = pqc_q1409_montgomery_reduce(t[4] * NTT_Y[i]);
  t[5] = pqc_q1409_montgomery_reduce(t[0] * t[0]);
  t[4] = t[4] + t[5];
  t[5] = pqc_q1409_montgomery_reduce(2 * t[0] * t[2]);
  t[6] = pqc_q1409_montgomery_reduce(t[1] * t[1]);
  t[5] = t[5] - t[6];
  t[6] = pqc_q1409_montgomery_reduce(t[3] * t[3]);
  t[6] = pqc_q1409_montgomery_reduce(t[6] * NTT_Y[i]);
  t[5] = t[5] - t[6];
  t[6] = pqc_q1409_montgomery_reduce(t[4] * t[4]);
  t[7] = pqc_q1409_montgomery_reduce(t[5] * t[5]);
  t[7] = pqc_q1409_montgomery_reduce(t[7] * NTT_Y[i]);
  s = t[6] - t[7];
  s = pqc_q1409_barrett_reduce(s);
  s = pqc_q1409_caddq_scalar(s);
  a2_0[i] = (int16_t)t[4];
  a2_1[i] = (int16_t)t[5];
  s_arr[i] = s;
 }
 if (!pqc_nev_batch_mont2_inv(s_inv, s_arr))
  { int result = 0; pqc_secure_clear(t, sizeof(t)); pqc_secure_clear(a2_0, sizeof(a2_0)); pqc_secure_clear(a2_1, sizeof(a2_1)); pqc_secure_clear(s_arr, sizeof(s_arr)); pqc_secure_clear(s_inv, sizeof(s_inv)); return result; }
 for (i = 0; i < 64; i++)
 {
  for (j = 0; j < 4; j++)
   t[j] = a[j * 64 + i];
  t[4] = a2_0[i];
  t[5] = a2_1[i];
  s = s_inv[i];
  t[4] = pqc_q1409_montgomery_reduce(t[4] * s);
  t[5] = pqc_q1409_montgomery_reduce(t[5] * s);
  t[6] = pqc_q1409_montgomery_reduce(t[0] * t[4]);
  t[7] = pqc_q1409_montgomery_reduce(t[1] * t[4]);
  t[0] = pqc_q1409_montgomery_reduce((t[0] + t[2]) * (t[4] - t[5]));
  t[1] = pqc_q1409_montgomery_reduce((t[1] - t[3]) * (t[4] + t[5]));
  t[2] = pqc_q1409_montgomery_reduce(t[2] * t[5]);
  t[3] = pqc_q1409_montgomery_reduce(t[3] * t[5]);
  t[4] = pqc_q1409_montgomery_reduce(t[2] * NTT_Y[i]);
  t[5] = pqc_q1409_montgomery_reduce(t[3] * NTT_Y[i]);
  r[i] = t[6] - t[4];
  r[64 + i] = t[5] - t[7];
  r[2 * 64 + i] = t[0] - t[6] + t[2];
  r[3 * 64 + i] = t[1] - t[7] + t[3];
 }
 { int result = 1; pqc_secure_clear(t, sizeof(t)); pqc_secure_clear(a2_0, sizeof(a2_0)); pqc_secure_clear(a2_1, sizeof(a2_1)); pqc_secure_clear(s_arr, sizeof(s_arr)); pqc_secure_clear(s_inv, sizeof(s_inv)); return result; }
}

static inline int pqc_nev_mont2_inverse4_judge(int16_t* r, const int16_t* a)
{
 (void)r;
 int32_t t[8];
 int16_t s;
 int i, j;
 for (i = 0; i < 64; i++)
 {
  for (j = 0; j < 4; j++)
   t[j] = a[j * 64 + i];
  t[4] = pqc_q1409_montgomery_reduce(2 * t[1] * t[3]);
  t[5] = pqc_q1409_montgomery_reduce(t[2] * t[2]);
  t[4] = t[5] - t[4];
  t[4] = pqc_q1409_montgomery_reduce(t[4] * NTT_Y[i]);
  t[5] = pqc_q1409_montgomery_reduce(t[0] * t[0]);
  t[4] = t[4] + t[5];
  t[5] = pqc_q1409_montgomery_reduce(2 * t[0] * t[2]);
  t[6] = pqc_q1409_montgomery_reduce(t[1] * t[1]);
  t[5] = t[5] - t[6];
  t[6] = pqc_q1409_montgomery_reduce(t[3] * t[3]);
  t[6] = pqc_q1409_montgomery_reduce(t[6] * NTT_Y[i]);
  t[5] = t[5] - t[6];
  t[6] = pqc_q1409_montgomery_reduce(t[4] * t[4]);
  t[7] = pqc_q1409_montgomery_reduce(t[5] * t[5]);
  t[7] = pqc_q1409_montgomery_reduce(t[7] * NTT_Y[i]);
  s = t[6] - t[7];
  s = pqc_q1409_barrett_reduce(s);
  s = pqc_q1409_caddq_scalar(s);
  if (s == 0)
   { int result = 0; pqc_secure_clear(t, sizeof(t)); return result; }
 }
 { int result = 1; pqc_secure_clear(t, sizeof(t)); return result; }
}

void pqc_q1409_mont_mul(pqc_q1409_poly* r, const pqc_q1409_poly* a, const pqc_q1409_poly* b)
{
 int16_t t0[512], t1[512], t2[512];
 int i,j;
 for (i = 0; i < 512/2; i++)
 {
  t0[i] = a->coeffs[i] + a->coeffs[512 / 2 + i];
  t1[i] = b->coeffs[i] + b->coeffs[512 / 2 + i];
 }
 pqc_nev_mont_mul4(t1,t0,t1);
 pqc_nev_mont_mul4(t0, a->coeffs, b->coeffs);
 pqc_nev_mont_mul4(t2, &a->coeffs[512/2], &b->coeffs[512 / 2]);
 for (i = 0; i < 7*64; i++)
  t1[i] -= (t0[i] + t2[i]);
 for (i = 0; i < 3 * 64; i++)
 {
  t0[4 * 64 + i] = (t0[4 * 64 + i] + t1[i]);
  t2[i] = (t1[4 * 64 + i] + t2[i]);
 }
 for(i=0;i<7;i++)
  for (j = 0; j < 64; j++)
   t2[i * 64 + j] = pqc_q1409_montgomery_reduce(t2[i * 64 + j] * NTT_Y[j]);
 for (i = 0; i < 7 * 64; i++)
  r->coeffs[i] = t0[i] + t2[i];
 for (i = 0; i < 64; i++)
  r->coeffs[7 * 64 + i] = t1[3 * 64 + i];
 pqc_secure_clear(t0, sizeof(t0)); pqc_secure_clear(t1, sizeof(t1)); pqc_secure_clear(t2, sizeof(t2));
}

int pqc_q1409_mont2_inverse(pqc_q1409_poly* r, const pqc_q1409_poly*a)
{
 int16_t t0[4 * 64], t1[4 * 64];
 int16_t b0[7 * 64], b1[7 * 64];
 int i, j;
 for (j = 0; j < 4; j++)
 {
  memcpy(&t0[j * 64], &a->coeffs[2 * j * 64], 64 * 2);
  memcpy(&t1[j * 64], &a->coeffs[(2 * j + 1) * 64], 64 * 2);
 }
 pqc_nev_mont_square4(b0, t0);
 pqc_nev_mont_square4(b1, t1);
 for (j = 0; j < 64; j++)
 {
  b0[4 * 64 + j] = pqc_q1409_montgomery_reduce(b0[4 * 64 + j] * NTT_Y[j]);
  b1[3 * 64 + j] = pqc_q1409_montgomery_reduce(b1[3 * 64 + j] * NTT_Y[j]);
  b0[j] = b0[j] + b0[4 * 64 + j] - b1[3 * 64 + j];
  b0[5 * 64 + j] = pqc_q1409_montgomery_reduce(b0[5 * 64 + j] * NTT_Y[j]);
  b1[4 * 64 + j] = pqc_q1409_montgomery_reduce(b1[4 * 64 + j] * NTT_Y[j]);
  b0[64 + j] = b0[64 + j] + b0[5 * 64 + j] - b1[j] - b1[4 * 64 + j];
  b0[6 * 64 + j] = pqc_q1409_montgomery_reduce(b0[6 * 64 + j] * NTT_Y[j]);
  b1[5 * 64 + j] = pqc_q1409_montgomery_reduce(b1[5 * 64 + j] * NTT_Y[j]);
  b0[2 * 64 + j] = b0[2 * 64 + j] + b0[6 * 64 + j] - b1[64 + j] - b1[5 * 64 + j];
  b1[6 * 64 + j] = pqc_q1409_montgomery_reduce(b1[6 * 64 + j] * NTT_Y[j]);
  b0[3 * 64 + j] = b0[3 * 64 + j] - b1[2 * 64 + j] - b1[6 * 64 + j];
 }
 if (!pqc_nev_mont2_inverse4(b1, b0))
  { int result = 0; pqc_secure_clear(t0, sizeof(t0)); pqc_secure_clear(t1, sizeof(t1)); pqc_secure_clear(b0, sizeof(b0)); pqc_secure_clear(b1, sizeof(b1)); return result; }
 pqc_nev_mont_mul4(b0, b1, t0);
 pqc_nev_mont_mul4(b1, b1, t1);
 for (i = 0; i < 3; i++)
  for (j = 0; j < 64; j++)
  {
   b0[(4 + i) * 64 + j] = pqc_q1409_montgomery_reduce(b0[(4 + i) * 64 + j] * NTT_Y[j]);
   b1[(4 + i) * 64 + j] = pqc_q1409_montgomery_reduce(b1[(4 + i) * 64 + j] * NTT_Y[j]);
   r->coeffs[2 * i * 64 + j] = b0[i * 64 + j] + b0[(4 + i) * 64 + j];
   r->coeffs[(2 * i + 1) * 64 + j] = -b1[i * 64 + j] - b1[(4 + i) * 64 + j];
  }
 for (i = 3; i < 4; i++)
 {
  memcpy(&r->coeffs[2 * i * 64], &b0[i * 64], 64 * 2);
  for (j = 0; j < 64; j++)
   r->coeffs[(2 * i + 1) * 64 + j] = -b1[i * 64 + j];
 }
 { int result = 1; pqc_secure_clear(t0, sizeof(t0)); pqc_secure_clear(t1, sizeof(t1)); pqc_secure_clear(b0, sizeof(b0)); pqc_secure_clear(b1, sizeof(b1)); return result; }
}

int pqc_q1409_mont2_inverse_judge(const pqc_q1409_poly*a)
{
 int16_t t0[4 * 64], t1[4 * 64];
 int16_t b0[7 * 64], b1[7 * 64];
 int j;
 for (j = 0; j < 4; j++)
 {
  memcpy(&t0[j * 64], &a->coeffs[2 * j * 64], 64 * 2);
  memcpy(&t1[j * 64], &a->coeffs[(2 * j + 1) * 64], 64 * 2);
 }
 pqc_nev_mont_square4(b0, t0);
 pqc_nev_mont_square4(b1, t1);
 for (j = 0; j < 64; j++)
 {
  b0[4 * 64 + j] = pqc_q1409_montgomery_reduce(b0[4 * 64 + j] * NTT_Y[j]);
  b1[3 * 64 + j] = pqc_q1409_montgomery_reduce(b1[3 * 64 + j] * NTT_Y[j]);
  b0[j] = b0[j] + b0[4 * 64 + j] - b1[3 * 64 + j];
  b0[5 * 64 + j] = pqc_q1409_montgomery_reduce(b0[5 * 64 + j] * NTT_Y[j]);
  b1[4 * 64 + j] = pqc_q1409_montgomery_reduce(b1[4 * 64 + j] * NTT_Y[j]);
  b0[64 + j] = b0[64 + j] + b0[5 * 64 + j] - b1[j] - b1[4 * 64 + j];
  b0[6 * 64 + j] = pqc_q1409_montgomery_reduce(b0[6 * 64 + j] * NTT_Y[j]);
  b1[5 * 64 + j] = pqc_q1409_montgomery_reduce(b1[5 * 64 + j] * NTT_Y[j]);
  b0[2 * 64 + j] = b0[2 * 64 + j] + b0[6 * 64 + j] - b1[64 + j] - b1[5 * 64 + j];
  b1[6 * 64 + j] = pqc_q1409_montgomery_reduce(b1[6 * 64 + j] * NTT_Y[j]);
  b0[3 * 64 + j] = b0[3 * 64 + j] - b1[2 * 64 + j] - b1[6 * 64 + j];
 }
 { int result = pqc_nev_mont2_inverse4_judge(b1, b0); pqc_secure_clear(t0, sizeof(t0)); pqc_secure_clear(t1, sizeof(t1)); pqc_secure_clear(b0, sizeof(b0)); pqc_secure_clear(b1, sizeof(b1)); return result; }
}

