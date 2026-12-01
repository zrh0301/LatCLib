#ifndef PQC_TRIQ_KEX_INTERNAL_H
#define PQC_TRIQ_KEX_INTERNAL_H
#include "core/pqc_kex.h"
#include "ngcc/rng.h"
enum { PQC_TRIQ_KEX_PK=2054,PQC_TRIQ_KEX_SK=2134,PQC_TRIQ_KEX_M1=6148,
       PQC_TRIQ_KEX_M2=8180,PQC_TRIQ_KEX_STA=8258,PQC_TRIQ_KEX_STB=8220 };
/* Private fixed-size protocol functions. Outputs may be partial on failure;
 * the public session wrapper stages them and erases all transient state. */
int pqc_triq_kex_keypair_with_rng(uint8_t*,size_t,uint8_t*,size_t,pqc_rng_func,void*);
int pqc_triq_kex_pass1(uint8_t*,uint8_t*,const uint8_t*,const uint8_t*,pqc_ngcc_rng*);
int pqc_triq_kex_pass2(uint8_t*,uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,pqc_ngcc_rng*);
int pqc_triq_kex_derive_a(uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*);
int pqc_triq_kex_derive_b(uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*);
int pqc_triq_kex_step_with_rng(void*,size_t,const uint8_t*,size_t,uint8_t*,size_t,size_t*,uint8_t*,size_t,size_t*,pqc_rng_func,void*);
const pqc_kex *pqc_ngcc_triq_kex_algorithm(void);
#endif
