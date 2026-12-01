#ifndef PQC_COMPASS_INTERNAL_H
#define PQC_COMPASS_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#if defined(PQC_NGCC_COMPASS_PARAM) && PQC_NGCC_COMPASS_PARAM != 128
#error "Only COMPASS-KEM-128 is integrated"
#endif
/* COMPASS-KEM-128. Disjoint exact-sized buffers. Invalid arguments leave
 * outputs unchanged; operational errors clear outputs. Implicit rejection
 * returns success with XOF(z || received ciphertext). NULL RNG uses local DRNG. */
int pqc_compass_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_compass_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_compass_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_compass_algorithm(void);
int pqc_compass_pke_keypair(uint8_t pk[672],uint8_t sk[768],const uint8_t seed[32]);
int pqc_compass_pke_enc(uint8_t ct[768],const uint8_t msg[32],const uint8_t pk[672],const uint8_t coins[32]);
int pqc_compass_pke_dec(uint8_t msg[32],const uint8_t ct[768],const uint8_t sk[768]);
#endif
