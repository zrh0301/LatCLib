#ifndef PQC_RING64513_H
#define PQC_RING64513_H
#include <stdint.h>
/* Z_64513[x]/(x^512+1), 128 quartic lanes. Ordinary representation;
 * inverse(forward(a))=a, mul consumes transformed coefficients.
 * All int32 inputs accepted; output centered [-32256,32256]. Exact aliases
 * are supported; partial overlap is unsupported. */
void pqc_q64513_ntt512(int32_t a[512]);
void pqc_q64513_invntt512(int32_t a[512]);
void pqc_q64513_mul512(int32_t out[512],const int32_t a[512],const int32_t b[512]);
#endif
