#ifndef PQC_GF256_11D_H
#define PQC_GF256_11D_H

#include <stdint.h>

/* Polynomial basis modulo x^8+x^4+x^3+x^2+1 (0x11d), used by Mito's
 * Reed-Solomon code. This representation is not the AES/DOVE 0x11b field.
 * Fixed-iteration arithmetic, without operand-indexed tables. inv(0) = 0. */
uint8_t pqc_gf256_11d_mul(uint8_t a, uint8_t b);
uint8_t pqc_gf256_11d_sqr(uint8_t a);
uint8_t pqc_gf256_11d_inv(uint8_t a);

#endif
