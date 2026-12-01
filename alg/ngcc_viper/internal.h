#ifndef PQC_VIPER_INTERNAL_H
#define PQC_VIPER_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#include "poly/pow2.h"
#if defined(PQC_NGCC_VIPER_PARAM) && PQC_NGCC_VIPER_PARAM != 128
#error "Only MAMBA-Viper-128 is integrated"
#endif
/* Exact disjoint buffers. Invalid arguments leave outputs unchanged;
 * operational errors clear outputs. Fixed-size rejected ciphertexts use the
 * specified implicit rejection key. NULL RNG selects a local DRNG. */
typedef uint16_t viper_poly[256];
int pqc_viper_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_viper_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_viper_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_viper_algorithm(void);
int pqc_viper_xof(uint8_t *,size_t,const uint8_t *,size_t,unsigned);
int pqc_viper_pke_keypair(uint8_t [608],uint8_t [768],const uint8_t [32],const uint8_t [32]);
int pqc_viper_pke_enc(uint8_t [736],const uint8_t [608],const uint8_t [16],const uint8_t [48]);
int pqc_viper_pke_dec(uint8_t [16],const uint8_t [768],const uint8_t [736]);
void pqc_viper_e8_encode(uint16_t [256],const uint8_t [16]);
void pqc_viper_e8_decode(uint8_t [16],const uint16_t [256]);
uint16_t pqc_viper_e8_label_to_coeff(unsigned,unsigned);
unsigned pqc_viper_e8_coeffs_to_label(const uint16_t [8]);
#endif
