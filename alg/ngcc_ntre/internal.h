#ifndef PQC_NTRE_INTERNAL_H
#define PQC_NTRE_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#define PQC_NTRE_PK_BYTES 972
#define PQC_NTRE_SK_BYTES 1976
#define PQC_NTRE_CT_BYTES 972
#define PQC_NTRE_SS_BYTES 64
/* Private length-bearing API, with disjoint caller-owned buffers and RNG state.
 * Invalid arguments leave outputs untouched. Operational failures clear outputs.
 * NTRE specifies explicit rejection: invalid ciphertext returns -1 and zero ss. */
int pqc_ntre_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                              pqc_rng_func rng, void *ctx);
int pqc_ntre_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                             const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx);
int pqc_ntre_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                            const uint8_t *sk, size_t sklen);
const pqc_kem *pqc_ngcc_ntre_algorithm(void);
#endif
