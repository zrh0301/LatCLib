#ifndef PQC_GF2EXT_H
#define PQC_GF2EXT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Polynomial-basis binary fields. Bit i is the coefficient of x^i.
 * GF(2^64): x^64 + x^4 + x^3 + x + 1.
 * GF(2^160): x^160 + x^5 + x^3 + x^2 + 1.
 * These are fixed domains, independent of any protocol or byte encoding. */
typedef struct {
    uint64_t values[3]; /* Least significant limb first; only 32 bits in limb 2. */
} pqc_gf2ext160;

uint64_t pqc_gf2ext64_mul(uint64_t a, uint64_t b);

/* GF(2^197), polynomial x^197 + x^21 + x^2 + x + 1. Least-significant
 * limb first; high 59 bits of limb 3 are ignored and outputs are canonical.
 * Valid objects are required. Exact out/input alias is supported; partial
 * overlap is not. Fixed iteration counts, no lookup tables or allocation. */
typedef struct { uint64_t values[4]; } pqc_gf2ext197;
void pqc_gf2ext197_mul(pqc_gf2ext197 *out, const pqc_gf2ext197 *a,
                     const pqc_gf2ext197 *b);
void pqc_gf2ext197_sqr(pqc_gf2ext197 *out, const pqc_gf2ext197 *a);


/* Inputs are valid objects. High 32 bits of limb 2 are ignored; output is
 * canonical. out may equal a or b exactly; partial object overlap is not a
 * supported contract. Fixed iteration counts, no lookup tables or allocation. */
void pqc_gf2ext160_mul(pqc_gf2ext160 *out, const pqc_gf2ext160 *a,
                     const pqc_gf2ext160 *b);
void pqc_gf2ext160_sqr(pqc_gf2ext160 *out, const pqc_gf2ext160 *a);
/* Fixed Itoh-Tsujii addition chain: 159 squares and 12 multiplications.
 * Zero maps to zero; input normalization and alias contracts are as above. */
void pqc_gf2ext160_inv(pqc_gf2ext160 *out, const pqc_gf2ext160 *a);
/* b is the low-degree polynomial in GF(2^160), not an embedding of the
 * separate GF(2^64) field. This specialization uses 64 iterations. */
void pqc_gf2ext160_mul64(pqc_gf2ext160 *out, const pqc_gf2ext160 *a,
                       uint64_t b);

#ifdef __cplusplus
}
#endif
#endif
