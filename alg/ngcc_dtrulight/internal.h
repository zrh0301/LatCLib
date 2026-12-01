#ifndef PQC_DTRULIGHT_INTERNAL_H
#define PQC_DTRULIGHT_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#define PQC_DTRULIGHT_PK_BYTES 640
#define PQC_DTRULIGHT_SK_BYTES 864
#define PQC_DTRULIGHT_CT_BYTES 512
#define PQC_DTRULIGHT_SS_BYTES 32
/* Private length-bearing API; buffers must be disjoint. Invalid arguments leave
 * outputs unchanged. RNG/hash failures clear correctly sized outputs. An invalid
 * fixed-size ciphertext returns 0 and a deterministic, public-key-bound fallback.
 * rng == NULL uses a fresh local DRNG seeded from the system on each operation;
 * explicit callbacks provide the complete random stream (including retry coins).
 * Key generation fails closed after 256 unsuccessful inverse attempts.
 * Public descriptor functions have fixed-size buffers, not runtime lengths. */
int pqc_dtrulight_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                                  pqc_rng_func rng, void *ctx);
int pqc_dtrulight_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                                 const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx);
int pqc_dtrulight_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                                const uint8_t *sk, size_t sklen);
const pqc_kem *pqc_ngcc_dtrulight_algorithm(void);
#endif
