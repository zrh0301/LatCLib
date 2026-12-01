#ifndef PQC_COMPASS_SIG_INTERNAL_H
#define PQC_COMPASS_SIG_INTERNAL_H
#define COMPASS_SIG_PK_BYTES 1664u
#define COMPASS_SIG_SK_BYTES 960u
#define COMPASS_SIG_SIG_BYTES 2080u
#include "util/rand.h"
/* Checked detached interfaces; invalid lengths/pointers leave output untouched.
 * After processing begins, any failure clears requested output and sets siglen=0.
 * Signature generation is deterministic; its RNG arguments are unused.
 * All buffers must be disjoint and sized as declared. */
int pqc_ngcc_compass_sig_keypair_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx);
int pqc_ngcc_compass_sig_signature_rng(uint8_t *sig,size_t capacity,size_t *siglen,const uint8_t *msg,size_t mlen,const uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx);
int pqc_ngcc_compass_sig_verify(const uint8_t *sig,size_t siglen,const uint8_t *msg,size_t mlen,const uint8_t *pk,size_t pklen);
#endif
