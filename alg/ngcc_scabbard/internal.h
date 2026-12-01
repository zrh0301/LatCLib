#ifndef PQC_SCABBARD_INTERNAL_H
#define PQC_SCABBARD_INTERNAL_H
#include "core/pqc_kem.h"
#include "ngcc/rng.h"
#include "ngcc/xof.h"
/* All Scabbard transcripts are byte-aligned. Compose the checked shared
 * counter stream so each matrix polynomial needs no heap allocation. */
static inline int pqc_scabbard_xof(uint8_t *out,size_t bytes,const uint8_t *in,size_t inlen)
{
    pqc_ngcc_xof stream={0};
    int rc=pqc_ngcc_xof_init(&stream,in,inlen);
    if(!rc)rc=pqc_ngcc_xof_bytes(&stream,out,bytes);
    pqc_ngcc_xof_clear(&stream);return rc?-1:0;
}
/* Exact byte lengths, disjoint input/output buffers. Argument errors leave
 * output unchanged; processing errors clear valid-sized outputs. The checked
 * entry points are internal; the public descriptor uses fixed sizes. */
int pqc_scabbard_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx);
int pqc_scabbard_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func rng,void *ctx);
int pqc_scabbard_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen);
int pqc_scabbard_pke_keypair(uint8_t *pk,uint8_t *sk,pqc_ngcc_rng *rng);
int pqc_scabbard_pke_enc(uint8_t *ct,const uint8_t *m,const uint8_t *pk,const uint8_t *coins);
int pqc_scabbard_pke_dec(uint8_t *m,const uint8_t *ct,const uint8_t *sk);
void pqc_scabbard_encode(uint16_t out[64],const uint8_t m[16]);
void pqc_scabbard_decode(uint8_t m[16],const uint16_t in[64]);
#endif
