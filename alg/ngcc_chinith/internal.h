#ifndef PQC_NGCC_CHINITH_INTERNAL_H
#define PQC_NGCC_CHINITH_INTERNAL_H
#include "util/rand.h"
#define CHINITH_PK_BYTES 32u
#define CHINITH_SK_BYTES 32u
#define CHINITH_SIG_BYTES 11864u
/* Author 0.0.2, non-EM SM4th d3 tight profile. Buffers must be disjoint and
 * sized as declared. Invalid pointers/lengths leave output unchanged; after
 * processing starts, failure clears output and sets signature length to zero. */
int pqc_ngcc_chinith_keypair_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                                pqc_rng_func rng, void *ctx);
int pqc_ngcc_chinith_signature_rng(uint8_t *sig, size_t capacity, size_t *siglen,
                                  const uint8_t *msg, size_t mlen,
                                  const uint8_t *sk, size_t sklen,
                                  pqc_rng_func rng, void *ctx);
int pqc_ngcc_chinith_verify(const uint8_t *sig, size_t siglen, const uint8_t *msg,
                           size_t mlen, const uint8_t *pk, size_t pklen);
#endif
