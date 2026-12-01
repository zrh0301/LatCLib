#ifndef PQC_NGCC_SCLOUD_H
#define PQC_NGCC_SCLOUD_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#define PQC_SCLOUD_PK_BYTES 6096
#define PQC_SCLOUD_SK_BYTES 7440
#define PQC_SCLOUD_CT_BYTES 6160
#define PQC_SCLOUD_SS_BYTES 16
/* Only Scloudplus-128-AES-packed10. Buffers must be disjoint and have the
 * fixed lengths above. NULL rng selects OS entropy. Operational failures
 * leave outputs untouched; invalid ciphertexts use implicit rejection. */
int pqc_scloud_keypair_rng(uint8_t *pk, uint8_t *sk, pqc_rng_func rng, void *ctx);
int pqc_scloud_encaps_rng(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                        pqc_rng_func rng, void *ctx);
int pqc_scloud_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
const pqc_kem *pqc_ngcc_scloud_algorithm(void);
#endif
