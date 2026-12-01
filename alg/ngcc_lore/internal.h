#ifndef PQC_LORE_INTERNAL_H
#define PQC_LORE_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#if defined(PQC_NGCC_LORE_PARAM) && PQC_NGCC_LORE_PARAM != 1
#error "Only Lore-L1 SM3 is integrated"
#endif
/* Disjoint exact-sized buffers. Invalid lengths leave outputs unchanged;
 * operational failures clear outputs. Invalid fixed-size ct uses rejection. */
int pqc_lore_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_lore_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_lore_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_lore_algorithm(void);
int pqc_lore_pke_keypair(uint8_t pk[610],uint8_t sk[1434],const uint8_t seed[32]);
int pqc_lore_pke_enc(uint8_t ct[706],const uint8_t msg[16],const uint8_t pk[610],const uint8_t coins[32]);
int pqc_lore_pke_dec(uint8_t msg[16],const uint8_t ct[706],const uint8_t sk[1434]);
#endif
