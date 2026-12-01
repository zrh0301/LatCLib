#ifndef PQC_NGCC_GREATWALL_INTERNAL_H
#define PQC_NGCC_GREATWALL_INTERNAL_H
#include "core/pqc_signature.h"
#include "util/rand.h"
#define GREATWALL_PK_BYTES 50u
#define GREATWALL_SK_BYTES 50u
#define GREATWALL_SIG_BYTES 8012u
/* Selected 192f reference SHAKE256 profile. Published multi-target estimates
 * reduce its claimed 192-bit level; this is not a 192-bit security guarantee.
 * Buffers must be disjoint. Bad arguments preserve outputs. Operational errors
 * clear key/signature outputs and report zero produced signature bytes. */
int pqc_ngcc_greatwall_keypair_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_ngcc_greatwall_signature_rng(uint8_t *,size_t,size_t *,const uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_ngcc_greatwall_verify(const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_signature *pqc_ngcc_greatwall_algorithm(void);
#endif
