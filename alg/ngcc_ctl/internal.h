#ifndef PQC_CTL_INTERNAL_H
#define PQC_CTL_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#if defined(PQC_NGCC_CTL_PARAM) && PQC_NGCC_CTL_PARAM != 128
#error "Only CTL-257-512 (128-bit profile) is integrated"
#endif
/* Exact disjoint buffers. Invalid arguments leave outputs unchanged;
 * operational/encoding errors clear outputs. A validly encoded rejected
 * ciphertext gets the specified implicit fallback; bad encodings return -1.
 * NULL RNG selects a locally seeded DRNG. */
int pqc_ctl_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_ctl_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_ctl_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_ctl_algorithm(void);
#endif
