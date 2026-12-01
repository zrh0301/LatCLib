#ifndef PQC_RING257_H
#define PQC_RING257_H
#include <stdint.h>
/* Z_257[x]/(x^512+1), split into 128 quartic lanes in bit-reversed order.
 * Inputs may be arbitrary int16_t representatives. Outputs are centered in
 * [-128,128]. Montgomery R=2^16 is 1 mod257: no implicit scaling factor.
 * invntt(ntt(a)) = a mod257. Multiplication consumes transformed arrays and
 * supports exact out==a/out==b aliases; partial overlap is unsupported. */
void pqc_q257_ntt512(int16_t a[512]);
void pqc_q257_invntt512(int16_t a[512]);
void pqc_q257_mul512(int16_t out[512],const int16_t a[512],const int16_t b[512]);
/* Ordinary inverse of a transformed polynomial. Return 1 if any quartic
 * factor is noninvertible, leaving out unchanged; return 0 on success.
 * Exact out==a alias is supported. */
int pqc_q257_inverse512(int16_t out[512],const int16_t a[512]);
#endif
