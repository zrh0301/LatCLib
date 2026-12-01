#ifndef PQC_RING769_H
#define PQC_RING769_H
#include "poly/fp16.h"

/* Shared DTRU-Light/FLIT128/ZEN128 ring F_769[x]/(x^512+1), decomposed into
 * 128 quartic factors. R=2^16, R mod q=171, R^-1 mod q=9. */
#define PQC_Q769 769
#define PQC_Q769_N 512
extern const int16_t pqc_q769_zetas[128];
extern const int16_t pqc_q769_zetas_inv[128];

/* The same Montgomery input domain as fp16; Barrett accepts all int16 values. */
static inline int16_t pqc_q769_montgomery_reduce(int32_t a)
{
    const fp16_ctx field={769,64769,42,19};
    return fp16_montgomery_reduce(a,&field);
}
static inline int16_t pqc_q769_barrett_reduce(int16_t a)
{
    int32_t t=((int32_t)21817*a)>>24;
    return (int16_t)(a-t*769);
}
static inline int16_t pqc_q769_canonical(int16_t a)
{
    int32_t r=pqc_q769_barrett_reduce(a);
    r+=(r>>31)&769;
    r-=769;
    return (int16_t)(r+((r>>31)&769));
}
/* Product / R modulo q; requires |a*b| <= 2^15*q, as for reduction. */
static inline int16_t pqc_q769_fqmul(int16_t a,int16_t b)
{ return pqc_q769_montgomery_reduce((int32_t)a*b); }
int16_t pqc_q769_inverse(int16_t a); /* ordinary field inverse; inv(0)=0 */

/* Both normalize inputs first, so all int16 coefficients are accepted.
 * Forward output is lazy; inverse produces R*a, not a. In particular,
 * invntt(ntt(a)) = R*a (mod q). Arrays contain exactly 512 coefficients. */
void pqc_q769_ntt(int16_t a[PQC_Q769_N]);
void pqc_q769_invntt(int16_t a[PQC_Q769_N]);
/* Product / R modulo x^4-zeta/R. zeta is a Montgomery-encoded root.
 * Exact out==a or out==b aliases are allowed; partial overlap is not. */
void pqc_q769_basemul(int16_t out[4],const int16_t a[4],const int16_t b[4],int16_t zeta);
/* Ordinary inverse in the same quartic factor. Return 1 when noninvertible,
 * leaving out unchanged, or 0 on success. Exact out==a alias is allowed. */
int pqc_q769_baseinv(int16_t out[4],const int16_t a[4],int16_t zeta);

/* PolarLAC ordering for F_769[x]/(x^1024+1), 128 degree-8 factors.
 * The roots are a public index/sign permutation of pqc_q769_zetas. */
int16_t pqc_q769_zetas1024(unsigned index); /* public index 0..127 */
/* Standard entry accepts all int16 values and first canonicalizes to [0,768].
 * Output representatives lie strictly between -6152 and 6152. */
void pqc_q769_ntt1024(int16_t a[1024]);
/* Byte-compatible forward entry: every input must be in [-768,768]. It
 * deliberately does not normalize before butterflies, preserving the raw
 * signed NTT secret encoding of PolarLAC's ternary inputs. Output lies
 * strictly between -6152 and 6152, congruent to ntt1024 modulo 769. */
void pqc_q769_ntt1024_raw(int16_t a[1024]);
/* All int16 inputs accepted. Output is canonical [0,768], with
 * invntt1024(ntt1024(a)) = 171*a mod 769 (R=65536, not ordinary a).
 * Final scale is 655=R^2/128 mod 769. */
void pqc_q769_invntt1024(int16_t a[1024]);
/* Canonical output of product/R mod (x^8-zeta/R). All int16 inputs and
 * roots accepted; exact out==a/out==b aliases allowed, no partial overlap. */
void pqc_q769_basemul8(int16_t out[8],const int16_t a[8],const int16_t b[8],int16_t zeta);
#endif
