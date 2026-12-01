#ifndef PQC_PLAC512STAR_H
#define PQC_PLAC512STAR_H
#include "ngcc/rng.h"
#include <stddef.h>
#include <stdint.h>
enum {PQC_PLAC_PK=2522,PQC_PLAC_SK=6682,PQC_PLAC_C=2970,
      PQC_PLAC_C2=5428,PQC_PLAC_SS=64,PQC_PLAC_TSK=4096};
/* Private fixed-size backend. Data outputs may be partial on failure; public
 * adapters stage and clear them. All pointer arrays have the sizes above.
 * Corrected specification profile, distinct from the defective official KAT. */
int pqc_plac_keygen(uint8_t*,uint8_t*,pqc_ngcc_rng*);
int pqc_plac_keygen_temporary(uint8_t*,uint8_t*,const uint8_t[64]);
int pqc_plac_enc(uint8_t*,uint8_t*,const uint8_t*,pqc_ngcc_rng*);
int pqc_plac_dec(uint8_t*,const uint8_t*,const uint8_t*);
int pqc_plac_enc2(uint8_t*,uint8_t*,const uint8_t*,const uint8_t*,pqc_ngcc_rng*);
int pqc_plac_dec2(uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*);
int pqc_plac_public_canonical(const uint8_t*);
int pqc_plac_secret_valid(const uint8_t*);
#endif
