#ifndef PQC_NGCC_PHOENIX_API_H
#define PQC_NGCC_PHOENIX_API_H
#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "util/rand.h"

/* Private deterministic entry points. A NULL callback uses the system RNG. */
int pqc_ngcc_phoenix_keypair_rng(uint8_t *pk, uint8_t *sk,
                                pqc_rng_func rng, void *rng_ctx);
int pqc_ngcc_phoenix_signature_rng(uint8_t *sig, size_t *siglen,
                                  const uint8_t *m, size_t mlen,
                                  const uint8_t *sk,
                                  pqc_rng_func rng, void *rng_ctx);
int pqc_ngcc_phoenix_verify(const uint8_t *sig, size_t siglen,
                           const uint8_t *m, size_t mlen, const uint8_t *pk);
int pqc_ngcc_phoenix_signature_length(const uint8_t *sig, size_t available,
                                     size_t *siglen);
#endif
