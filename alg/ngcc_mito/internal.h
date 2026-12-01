#ifndef PQC_MITO_INTERNAL_H
#define PQC_MITO_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#define PQC_MITO_PK_BYTES 3908
#define PQC_MITO_SK_BYTES 4052
#define PQC_MITO_CT_BYTES 5796
#define PQC_MITO_SS_BYTES 64
int pqc_mito_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_mito_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_mito_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_mito_algorithm(void);
#endif
