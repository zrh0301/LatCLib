#ifndef PQC_FLIT_INTERNAL_H
#define PQC_FLIT_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#define PQC_FLIT_PK_BYTES 615
#define PQC_FLIT_SK_BYTES 1351
#define PQC_FLIT_CT_BYTES 512
#define PQC_FLIT_SS_BYTES 32
/* FLIT128, original SM3 reference profile. Buffers must be disjoint.
 * Invalid arguments leave outputs unchanged; operational failures clear valid
 * output buffers. Fixed-length invalid ciphertexts use implicit rejection.
 * NULL rng selects the shared per-operation, OS-seeded NGCC DRNG. Explicit
 * callbacks supply the complete stream. Key generation never reuses a nonce. */
int pqc_flit_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                              pqc_rng_func rng, void *ctx);
int pqc_flit_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                             const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx);
int pqc_flit_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                            const uint8_t *sk, size_t sklen);
const pqc_kem *pqc_ngcc_flit_algorithm(void);
#endif
