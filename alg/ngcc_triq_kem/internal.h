#ifndef PQC_TRIQ_KEM_INTERNAL_H
#define PQC_TRIQ_KEM_INTERNAL_H
#include "core/pqc_kem.h"
#include "ngcc/rng.h"
/* Exact lengths; disjoint buffers. Argument rejection leaves outputs alone,
 * operational errors clear correctly sized outputs. Public calls use OS RNG. */
int pqc_triq_kem_keypair_with_rng(uint8_t*,size_t,uint8_t*,size_t,pqc_rng_func,void*);
int pqc_triq_kem_encaps_with_rng(uint8_t*,size_t,uint8_t*,size_t,const uint8_t*,size_t,pqc_rng_func,void*);
int pqc_triq_kem_decaps_checked(uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
#endif
