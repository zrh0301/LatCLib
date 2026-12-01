#ifndef PQC_POLARLAC_INTERNAL_H
#define PQC_POLARLAC_INTERNAL_H
#include "core/pqc_kem.h"
#include "ngcc/plac512star.h"
/* Exact byte lengths and disjoint buffers. NULL/length argument errors leave
 * outputs unchanged. Processing errors, including invalid key encodings,
 * clear all valid-sized outputs. The descriptor uses the system RNG.
 * Honest generated secret keys are required: encoding checks do not prove
 * the relationship between an arbitrary secret and its embedded public key. */
int pqc_polarlac_keypair_with_rng(uint8_t*,size_t,uint8_t*,size_t,pqc_rng_func,void*);
int pqc_polarlac_encaps_with_rng(uint8_t*,size_t,uint8_t*,size_t,const uint8_t*,size_t,pqc_rng_func,void*);
int pqc_polarlac_decaps_checked(uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
const pqc_kem *pqc_ngcc_polarlac_algorithm(void);
#endif
