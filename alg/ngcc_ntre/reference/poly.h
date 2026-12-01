/* NTRE-128 reference, NGCC kem-27; ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043. Adapted for shared LatCLib kernels. */
#ifndef PQC_NTRE_POLY_H
#define PQC_NTRE_POLY_H

#include <stdint.h>
#define poly pqc_ntre_poly
#define poly_tobytes pqc_ntre_poly_tobytes
#define poly_frombytes pqc_ntre_poly_frombytes
#define poly_cbd1 pqc_ntre_poly_cbd1
#define poly_cbd1_prime pqc_ntre_poly_cbd1_prime
#define poly_msg_mod2_to_bytes pqc_ntre_poly_msg_mod2_to_bytes
#define poly_ntt pqc_ntre_poly_ntt
#define poly_invntt pqc_ntre_poly_invntt
#define poly_baseinv pqc_ntre_poly_baseinv
#define poly_basemul pqc_ntre_poly_basemul
#define poly_basemul_add pqc_ntre_poly_basemul_add
#define poly_sub pqc_ntre_poly_sub
#define poly_double pqc_ntre_poly_double
#define poly_double_add_one pqc_ntre_poly_double_add_one

#include "params.h"

/*
 * Element of R_q = Z_q[X]/(X^n - X^(n/2) + 1)
 * Stored as the n coefficients in little-endian order.
 */
typedef struct {
    int16_t coeffs[NTRE_N];
} poly;

/* Pack/unpack 12-bit coefficients into bytes (3 bytes per 2 coefficients). */
void poly_tobytes(uint8_t r[NTRE_POLYBYTES], const poly *a);
void poly_frombytes(poly *r, const uint8_t a[NTRE_POLYBYTES]);

void poly_cbd1(poly *r, const uint8_t buf[NTRE_SAMPLEBYTES]);
void poly_cbd1_prime(poly *r,
                     const uint8_t msg[NTRE_MSGBYTES],
                     const uint8_t coins[NTRE_ERROR_RANDOMBYTES]);
void poly_msg_mod2_to_bytes(uint8_t msg[NTRE_MSGBYTES], const poly *a);

/* NTT and arithmetic in the NTT domain. */
void poly_ntt(poly *r);
void poly_invntt(poly *r);
int  poly_baseinv(poly *r, const poly *a);
void poly_basemul(poly *r, const poly *a, const poly *b);
void poly_basemul_add(poly *r, const poly *a, const poly *b, const poly *c);
void poly_sub(poly *r, const poly *a, const poly *b);
void poly_double(poly *r, const poly *a);
void poly_double_add_one(poly *r, const poly *a);

#endif
