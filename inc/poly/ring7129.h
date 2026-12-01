#ifndef PQC_RING7129_H
#define PQC_RING7129_H
#include "poly/fp16.h"
#ifdef __cplusplus
extern "C" {
#endif
/* F_7129[x]/(x^648-x^324+1), split into216 cubic factors.
 * R=65536=1375 modq. All inputs accept the full int16 range. NTT outputs
 * centered residues; forward transform uses the original cubic factor order.
 * Lane2i has root zetas[108+i]/R, lane2i+1 its negative, in x^3-root.
 * Array pointers must be non-NULL and address the stated complete arrays.
 * Exact aliases are supported; other partial overlaps are unsupported. */
extern const int16_t pqc_q7129_zetas[216];
/* Both arrays occupy648 coefficients. Inverse_mont(forward(a))=R*a;
 * inverse(forward(a))=a. */
void pqc_q7129_ntt(int16_t out[648],const int16_t in[648]);
void pqc_q7129_invntt_mont(int16_t out[648],const int16_t in[648]);
void pqc_q7129_invntt(int16_t out[648],const int16_t in[648]);
/* Cubic product/R, with zeta encoded as R*root. */
void pqc_q7129_basemul(int16_t out[3],const int16_t a[3],const int16_t b[3],int16_t zeta);
/* Cubic inverse timesR^2. Return1 if noninvertible, leaving output unchanged;
 * return0 on success. Exact out==a is supported. */
int pqc_q7129_baseinv(int16_t out[3],const int16_t a[3],int16_t zeta);
static inline int16_t pqc_q7129_center(int32_t x)
{int32_t r=x%7129;r+=((r>>31)&7129);r-=7129*(r>3564);return (int16_t)r;}
/* Same input bound as fp16: |x| <=32768*7129; result is congruent tox/R. */
static inline int16_t pqc_q7129_montgomery_reduce(int32_t x)
{const fp16_ctx field={7129,46185,4,1440};return fp16_montgomery_reduce(x,&field);}
#ifdef __cplusplus
}
#endif
#endif
