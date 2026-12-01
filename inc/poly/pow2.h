#ifndef PQC_POLY_POW2_H
#define PQC_POLY_POW2_H
#include <stddef.h>
#include <stdint.h>
#define PQC_POLY256_POW2_WORKSPACE_WORDS 2453
/* Multiply modulo (x^256+1,2^logq), for 1<=logq<=16. Accepts arbitrary
 * uint16 coefficients; output is canonical. Exact out==a/out==b aliases are
 * allowed. Workspace must be disjoint from input/output and contain at least
 * WORKSPACE_WORDS uint16 elements; partial output/input overlap unsupported.
 * Caller owns and clears the workspace, which may contain secret data.
 * Return -1 on NULL/invalid size/logq with output and workspace unchanged;
 * return 0 on success. Toom4 for logq<=13, Karatsuba otherwise. */
int pqc_poly256_mul_negacyclic_pow2(uint16_t out[256],const uint16_t a[256],
    const uint16_t b[256],unsigned logq,uint16_t *workspace,size_t words);
#define PQC_POLY64_POW2_WORKSPACE_WORDS 283
/* Same contracts as the 256-coefficient routine above; 64 coefficients and
 * a 283-word workspace. Uses the shared two-level Karatsuba kernel. */
int pqc_poly64_mul_negacyclic_pow2(uint16_t out[64],const uint16_t a[64],
    const uint16_t b[64],unsigned logq,uint16_t *workspace,size_t words);
#endif
