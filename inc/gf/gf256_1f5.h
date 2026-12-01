#ifndef PQC_GF256_1F5_H
#define PQC_GF256_1F5_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
/* Polynomial basis modulo x^8+x^7+x^6+x^5+x^4+x^2+1 (0x1f5).
 * This is the SM4 proof representation, distinct from AES's 0x11b domain.
 * Fixed iteration counts and no operand-indexed tables; inv(0) = 0. */
uint8_t pqc_gf256_1f5_mul(uint8_t a, uint8_t b);
uint8_t pqc_gf256_1f5_sqr(uint8_t a);
uint8_t pqc_gf256_1f5_inv(uint8_t a);
#ifdef __cplusplus
}
#endif
#endif
