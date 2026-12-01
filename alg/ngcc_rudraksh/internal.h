#ifndef PQC_RUDRAKSH_INTERNAL_H
#define PQC_RUDRAKSH_INTERNAL_H
#include "core/pqc_kem.h"
#include "ngcc/rng.h"
/* Exact byte lengths, disjoint input/output buffers. Argument errors leave
 * output unchanged; processing errors clear valid-sized outputs. The checked
 * entry points are internal; the public descriptor uses fixed sizes. */
int pqc_rudraksh_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx);
int pqc_rudraksh_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func rng,void *ctx);
int pqc_rudraksh_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen);
int pqc_rudraksh_pke_keypair(uint8_t *pk,uint8_t *sk,pqc_ngcc_rng *rng);
int pqc_rudraksh_pke_enc(uint8_t *ct,const uint8_t *m,const uint8_t *pk,const uint8_t *coins);
void pqc_rudraksh_pke_dec(uint8_t *m,const uint8_t *ct,const uint8_t *sk);
#endif
