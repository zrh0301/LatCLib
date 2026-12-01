#ifndef PQC_FP127_H
#define PQC_FP127_H
#include <stddef.h>
#include <stdint.h>
/* Canonical ordinary residues 0..126, byte representation. Fixed-work scalar
 * operations; exact vector aliases permitted. Matrix output must be disjoint.
 * inner supports arbitrary length by bounded chunks, including n=0 (NULL inputs).
 * A zero-column matrix produces zero rows without accessing matrix or v.
 * Matrix dimensions must refer to valid caller buffers without size_t overflow. */
uint8_t pqc_fp127_add(uint8_t a,uint8_t b);
uint8_t pqc_fp127_sub(uint8_t a,uint8_t b);
uint8_t pqc_fp127_mul(uint8_t a,uint8_t b);
uint8_t pqc_fp127_neg(uint8_t a);
uint8_t pqc_fp127_inner(const uint8_t *a,const uint8_t *b,size_t n);
void pqc_fp127_matvec(uint8_t *out,const uint8_t *matrix,const uint8_t *v,size_t rows,size_t cols);
#endif
