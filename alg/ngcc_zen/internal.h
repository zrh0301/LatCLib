#ifndef PQC_ZEN_INTERNAL_H
#define PQC_ZEN_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
/* Invalid arguments leave outputs unchanged; primitive failures clear outputs.
 * Buffers must have the stated sizes and be disjoint. */
int pqc_zen_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_zen_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_zen_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_zen_algorithm(void);
#endif
