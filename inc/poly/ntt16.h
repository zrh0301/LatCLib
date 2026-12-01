#ifndef PQC_NTT16_H
#define PQC_NTT16_H

#include <stddef.h>
#include <stdint.h>

/* 64-point negacyclic NTT over q = 3329, primitive 128th root 33.
 * Input/output ranges and ordinary-domain inverse scaling are the same as
 * the 128-point pair below. Lane j evaluates at 33^(2*bitrev6(j)+1). */
void pqc_ntt64(int16_t *a);
void pqc_invntt64(int16_t *a);

/* 128-point negacyclic NTT over q = 3329 for int16_t coefficient vectors.
 * The forward transform accepts |a_i| <= q and Barrett-reduces the output
 * into (-q, q). The inverse includes the 1/128 scaling and accepts the
 * same range, so invntt(ntt(a)) == a (mod q). */
void pqc_ntt128(int16_t *a);
void pqc_invntt128(int16_t *a);

/* Apply the transform to blocks consecutive independent 128-coefficient
 * vectors. */
void pqc_ntt128_blocks(int16_t *a, size_t blocks);
void pqc_invntt128_blocks(int16_t *a, size_t blocks);

/* Product in the split NTT domain, modulo x^(128*blocks) + 1. Each
 * lane is a polynomial in x reduced by x^blocks minus the lane's root.
 * Inputs are reduced NTT coefficients in [-3329, 3329]. Output has one
 * inverse Montgomery factor and is lazily reduced. Call fp16_poly_tomont
 * before taking the inverse transform. Exact aliasing is allowed.
 * Accepts 2, 4, 8 or 16 blocks. Returns -1 for other sizes with output unchanged. */
int pqc_ntt128_blocks_mont_mul(int16_t *out, const int16_t *a, const int16_t *b,
                                size_t blocks);

/* q=3329, degree256 incomplete transform with adjacent even/odd lanes.
 * Inputs must be reduced to [-3329,3329]. In-place forward output represents
 * a_even(y)+x*a_odd(y), y=17^(2*bitrev7(lane)+1). The inverse returns R*a,
 * R=2^16, matching the submitted Kyber-format protocol encodings.
 * Multiplication has one inverse Montgomery factor; inverse(mul(ntt(a),ntt(b)))
 * is the ordinary negacyclic product. Exact aliases allowed; partial overlap
 * unsupported. All pointers must name256 coefficients. */
void pqc_ntt256_interleaved(int16_t a[256]);
void pqc_invntt256_interleaved_tomont(int16_t a[256]);
int pqc_ntt256_interleaved_mont_mul(int16_t out[256],const int16_t a[256],const int16_t b[256]);

#endif
