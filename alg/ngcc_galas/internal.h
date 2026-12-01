#ifndef PQC_NGCC_GALAS_INTERNAL_H
#define PQC_NGCC_GALAS_INTERNAL_H
#include "core/pqc_signature.h"
#include "util/rand.h"
#define GALAS_PK_BYTES 40u
#define GALAS_SK_BYTES 40u
#define GALAS_SIG_BYTES 5964u
/* Only 160F is exposed. Do not reuse these keys in the S profile: combined
 * deterministic S/F signatures on the same message have a published attack.
 * Buffers must be disjoint. Invalid lengths/pointers preserve output; after
 * processing begins, errors clear output and set the signature length to0. */
int pqc_ngcc_galas_keypair_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_ngcc_galas_signature(uint8_t *,size_t,size_t *,const uint8_t *,size_t,const uint8_t *,size_t);
int pqc_ngcc_galas_verify(const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_signature *pqc_ngcc_galas_algorithm(void);
#endif
