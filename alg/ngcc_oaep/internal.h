#ifndef PQC_OAEP_NTRU_INTERNAL_H
#define PQC_OAEP_NTRU_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#include "poly/ring7129.h"
#if defined(PQC_NGCC_OAEP_PARAM) && PQC_NGCC_OAEP_PARAM != 128
#error "Only OAEP-NTRU-648 (128-bit target) is integrated"
#endif
int pqc_oaep_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_oaep_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_oaep_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_oaep_algorithm(void);
void pqc_oaep_encode(uint8_t [1053],const int16_t [648]);
int pqc_oaep_decode(int16_t [648],const uint8_t [1053]);
void pqc_oaep_sample(int16_t [648],const uint8_t [162]);
unsigned pqc_oaep_sotp_check(const int16_t [648],const uint8_t [162]);
void pqc_oaep_short(uint8_t [162],const int16_t [648]);
int pqc_oaep_inverse(int16_t [648],const int16_t [648]);
void pqc_oaep_multiply(int16_t [648],const int16_t [648],const int16_t [648]);
int pqc_oaep_hash(uint8_t *,size_t,uint8_t,const uint8_t *,size_t);
#endif
