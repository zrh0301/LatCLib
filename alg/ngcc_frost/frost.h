#ifndef PQC_NGCC_FROST_H
#define PQC_NGCC_FROST_H
#include "util/rand.h"
#include "core/pqc_kem.h"
#define PQC_FROST_PK_BYTES 5152
#define PQC_FROST_SK_BYTES 6736
#define PQC_FROST_CT_BYTES 5192
#define PQC_FROST_SS_BYTES 16
/* Algorithm-private fixed-size entry points. Buffers are disjoint. NULL rng
 * selects system entropy; explicit callbacks support independent KAT streams.
 * Failures leave output buffers untouched. Invalid ciphertexts of the required
 * size return 0 with the specified deterministic implicit-rejection key. */
int pqc_frost_keypair_rng(uint8_t *pk, uint8_t *sk, pqc_rng_func rng, void *ctx);
int pqc_frost_encaps_rng(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                       pqc_rng_func rng, void *ctx);
int pqc_frost_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
const pqc_kem *pqc_ngcc_frost_algorithm(void);
#endif
