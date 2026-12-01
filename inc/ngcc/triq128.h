#ifndef PQC_NGCC_TRIQ128_H
#define PQC_NGCC_TRIQ128_H
#include <stddef.h>
#include <stdint.h>
#include "ngcc/rng.h"
#ifdef __cplusplus
extern "C" {
#endif
/* The separate KEM and KEX submissions share mathematics but use different
 * hash and XOF consumption domains. Do not exchange their keys/ciphertexts.
 * Fixed-size internal primitives: disjoint buffers, 0 success/-1 error.
 * Callers stage outputs and clear temporary storage on failure. */
enum { PQC_TRIQ128_KEM=0, PQC_TRIQ128_KEX=1 };
enum { PQC_TRIQ128_PK=2054, PQC_TRIQ128_SK=2102,
       PQC_TRIQ128_CT=4086, PQC_TRIQ128_SS=16 };
int pqc_triq128_keypair_seed(unsigned suite,uint8_t *pk,uint8_t *sk,const uint8_t seed[16]);
int pqc_triq128_encaps_coins(unsigned suite,uint8_t *ct,uint8_t *ss,const uint8_t *pk,const uint8_t coins[48]);
/* weak=1 is only the submitted ephemeral wKEM component of the KEX suite;
 * it omits FO re-encryption and must never be used as a standalone CCA KEM. */
int pqc_triq128_decaps(unsigned suite,uint8_t *ss,const uint8_t *ct,const uint8_t *sk,int weak);
int pqc_triq128_public_canonical(const uint8_t *pk);
/* Submitted operation PRNG: 48 entropy bytes, 48 personalization bytes,
 * domain 0, then the first n bytes (n <= 48). No mutable global state. */
int pqc_triq128_rng_expand(pqc_ngcc_rng *rng,uint8_t *out,size_t n);
#ifdef __cplusplus
}
#endif
#endif
