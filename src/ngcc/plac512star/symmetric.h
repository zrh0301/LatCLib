#ifndef PQC_PLAC_SYMMETRIC_H
#define PQC_PLAC_SYMMETRIC_H
#include "ngcc/xof.h"
#include "util/secure_clear.h"
#include <string.h>
typedef struct {const uint8_t *seed;size_t seed_len_bytes;uint32_t block;uint8_t nonce;} xof128_stream;
static inline int bit_xof(size_t bits,const uint8_t *input,size_t input_bits,uint8_t *out) {
    pqc_ngcc_xof x;int rc=pqc_ngcc_xof_init(&x,input,input_bits/8);
    if(!rc)rc=pqc_ngcc_xof_bytes(&x,out,bits/8);
    pqc_ngcc_xof_clear(&x);return rc;
}
static inline void bit_xof128_stream_init(xof128_stream *x,const uint8_t *seed,size_t n,uint8_t nonce) {
    x->seed=seed;x->seed_len_bytes=n;x->block=0;x->nonce=nonce;
}
static inline int bit_xof128_stream_squeeze(xof128_stream *x,uint8_t *out,size_t n) {
    uint8_t in[71];size_t m=x->seed_len_bytes;uint32_t b=x->block++;int rc;
    memcpy(in,x->seed,m);in[m++]=x->nonce;in[m++]=(uint8_t)(b>>24);in[m++]=(uint8_t)(b>>16);
    in[m++]=(uint8_t)(b>>8);in[m++]=(uint8_t)b;rc=bit_xof(n*8,in,m*8,out);
    pqc_secure_clear(in,sizeof in);return rc;
}
static inline void bit_xof128_stream_release(xof128_stream *x){pqc_secure_clear(x,sizeof(*x));}
#endif
