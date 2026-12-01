#ifndef PQC_POLY_GF2X_H
#define PQC_POLY_GF2X_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Binary polynomials in little-significance-first uint64_t words: coefficient
 * i is bit i%64 of word i/64. This is a mathematical representation, not a
 * serialized byte format. The ring is GF(2)[x]/(x^nbits - 1), nbits >= 1.
 * Inputs and output occupy ceil(nbits/64) words. Unused high input bits are
 * ignored; high output bits are zero. Exact out==a, out==b, or a==b aliases
 * are supported; partial overlaps are not supported.
 *
 * Workspace is caller-owned, disjoint from all three polynomial arrays, and
 * reusable across calls. No allocation or global mutable state is used. It
 * contains intermediate input/product data after the call; callers handling
 * secrets should clear it when they no longer need it. */
/* Unreduced carry-less product of two 64-bit polynomials. out is a valid
 * two-word object: low coefficients first. Inputs are by value, so out may
 * refer to their original storage. No allocation; fixed 64 iterations. */
void pqc_gf2x_mul64(uint64_t out[2], uint64_t a, uint64_t b);

/* Minimum workspace in uint64_t words. Returns 0 for nbits==0 or when the
 * required workspace byte size cannot be represented by size_t. */
size_t pqc_gf2x_cyclic_workspace_words(size_t nbits);
/* Return 0 on success; -1 for null pointers, invalid nbits, or too little
 * workspace. Rejected calls leave out and workspace unchanged. Array lengths
 * and workspace disjointness remain the caller's responsibility. Work and
 * branches depend on public nbits, not coefficient values (no compiler or
 * complete side-channel guarantee). */
int pqc_gf2x_mul_cyclic(uint64_t *out, const uint64_t *a, const uint64_t *b,
                       size_t nbits, uint64_t *workspace, size_t workspace_words);
#ifdef __cplusplus
}
#endif
#endif
