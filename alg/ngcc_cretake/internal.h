#ifndef PQC_CRETAKE_INTERNAL_H
#define PQC_CRETAKE_INTERNAL_H
#include "core/pqc_kex.h"
#include "ngcc/plac512star.h"
enum {PQC_CRETAKE_PK=2522,PQC_CRETAKE_SK=6682,PQC_CRETAKE_M1=5492,
      PQC_CRETAKE_M2=5428,PQC_CRETAKE_SS=128,PQC_CRETAKE_STA=3098};
int pqc_cretake_keypair_with_rng(uint8_t*,size_t,uint8_t*,size_t,pqc_rng_func,void*);
/* Private sized protocol primitives; wrappers validate lengths and stage
 * outputs. Inputs refer to locally generated credentials or authenticated
 * canonical peer keys. No arbitrary identity-name input is part of CreTAKE. */
int pqc_cretake_pass1(uint8_t*,uint8_t*,const uint8_t*,const uint8_t*,pqc_ngcc_rng*);
int pqc_cretake_pass2(uint8_t*,uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,pqc_ngcc_rng*);
int pqc_cretake_derive(uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*);
int pqc_cretake_step_with_rng(void*,size_t,const uint8_t*,size_t,uint8_t*,size_t,size_t*,uint8_t*,size_t,size_t*,pqc_rng_func,void*);
const pqc_kex *pqc_ngcc_cretake_algorithm(void);
#endif
