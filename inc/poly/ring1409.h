#ifndef PQC_POLY_RING1409_H
#define PQC_POLY_RING1409_H
#include <stdint.h>
/* F_1409[X]/(X^512+1), stored as eight 64-element rows: index r*64+c
 * denotes X^r*(X^8)^c. Forward NTT transforms each row independently.
 * R=2^16 mod1409=722. inverse_ntt(ntt(a))=R*a; mont_mul=a*b/R;
 * mont2_inverse=R^2/a. NTT and binary arithmetic take coefficients within
 * [-1408,1408]; reduce/caddq normalize centered results. All pointers are
 * required, exact output/input alias is supported; partial overlap is not.
 * Inversion returns 1 for a unit and 0 otherwise (no output on failure).
 * This is a scalar kernel; no complete constant-time certification. */
typedef struct { int16_t coeffs[512]; } pqc_q1409_poly;
/* R=2^16, q=1409. Explicit unsigned low-word arithmetic avoids relying on
 * overflowing signed multiplication; the wide subtraction covers int32_t. */
static inline int16_t pqc_q1409_montgomery_reduce(int32_t a)
{
    uint16_t low = (uint16_t)((uint32_t)a * UINT32_C(14977));
    int32_t t = (int32_t)low - (int32_t)(low >> 15) * 65536;
    return (int16_t)(((int64_t)a - (int64_t)t * 1409) / 65536);
}
static inline int16_t pqc_q1409_fqmul(int16_t a, int16_t b)
{ return pqc_q1409_montgomery_reduce((int32_t)a * b); }
static inline int16_t pqc_q1409_barrett_reduce(int16_t a)
{
    const int32_t v = ((1 << 25) + 1409 / 2) / 1409;
    int32_t t = (v * a + (1 << 24)) >> 25;
    return (int16_t)(a - t * 1409);
}
static inline int16_t pqc_q1409_caddq_scalar(int16_t a)
{ return (int16_t)(a + ((a >> 15) & 1409)); }
int16_t pqc_q1409_mont2_inv(int16_t a);
void pqc_q1409_caddq(pqc_q1409_poly *r);
void pqc_q1409_reduce(pqc_q1409_poly *r);
void pqc_q1409_add(pqc_q1409_poly *r, const pqc_q1409_poly *a, const pqc_q1409_poly *b);
void pqc_q1409_ntt512(pqc_q1409_poly *r);
void pqc_q1409_invntt512(pqc_q1409_poly *r);
void pqc_q1409_mont_mul(pqc_q1409_poly *r, const pqc_q1409_poly *a, const pqc_q1409_poly *b);
int pqc_q1409_mont2_inverse(pqc_q1409_poly *r, const pqc_q1409_poly *a);
int pqc_q1409_mont2_inverse_judge(const pqc_q1409_poly *a);
void pqc_q1409_ntt64(int16_t *a);
void pqc_q1409_invntt64(int16_t *a);
#endif
