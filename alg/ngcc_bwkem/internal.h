#ifndef PQC_BWKEM_INTERNAL_H
#define PQC_BWKEM_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#define PQC_BWKEM_PK_BYTES 784
#define PQC_BWKEM_SK_BYTES 1585
#define PQC_BWKEM_CT_BYTES 768
#define PQC_BWKEM_SS_BYTES 16
/* Private checked entry points; caller owns RNG state. Output buffers must be
 * disjoint. Operational failures clear outputs; invalid arguments do not. */
int pqc_bwkem_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                              pqc_rng_func rng, void *ctx);
int pqc_bwkem_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                             const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx);
int pqc_bwkem_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                            const uint8_t *sk, size_t sklen);
const pqc_kem *pqc_ngcc_bwkem_algorithm(void);
#endif
