#ifndef PQC_NGCC_NEV_INTERNAL_H
#define PQC_NGCC_NEV_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
/* Exact sizes; argument errors preserve outputs. Processing failures and
 * explicit ciphertext rejection clear valid-sized outputs. No overlap. */
int pqc_nev_kem_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx);
int pqc_nev_kem_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func rng,void *ctx);
int pqc_nev_kem_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen);
#endif
