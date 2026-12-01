#ifndef PQC_QL_INTERNAL_H
#define PQC_QL_INTERNAL_H
#include "reference/params.h"
#include "util/rand.h"
/* Checked detached interfaces; invalid lengths/pointers leave output untouched.
 * After processing begins, any failure clears requested output and sets siglen=0.
 * All buffers must be disjoint and sized as declared. */
int pqc_ngcc_qingluan_keypair_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx);
int pqc_ngcc_qingluan_signature_rng(uint8_t *sig,size_t capacity,size_t *siglen,const uint8_t *msg,size_t mlen,const uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx);
int pqc_ngcc_qingluan_verify(const uint8_t *sig,size_t siglen,const uint8_t *msg,size_t mlen,const uint8_t *pk,size_t pklen);
#endif
