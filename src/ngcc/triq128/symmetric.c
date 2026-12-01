/* Adapted from TriQ-KEM-128 (kem-37) and TriQ-KEX-128 (kex-09),
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043. Shared mathematics;
 * each submitted hash and stream suite retains its own byte conventions. */
#include "internal.h"
#include "ngcc/auxfunc.h"
#include "ngcc/xof.h"
#include <string.h>

int pqc_triq128_rng_expand(pqc_ngcc_rng *rng,uint8_t *out,size_t n)
{
    uint8_t input[97];int rc=-1;
    if(!rng||!out||n>48)return -1;
    if(pqc_ngcc_rng_bytes(rng,input,48)||pqc_ngcc_rng_bytes(rng,input+48,48))goto cleanup;
    input[96]=0;rc=pseudoXOF(n*8,input,sizeof(input)*8,out);
cleanup:
    pqc_secure_clear(input,sizeof(input));return rc?-1:0;
}

int pqc_triq128_xof_init(pqc_triq128_xof *ctx,unsigned suite,const uint8_t *seed,size_t n,uint8_t domain)
{
    if(!ctx||suite>1||n>128||(!seed&&n))return -1;
    memset(ctx,0,sizeof(*ctx));
    if(n)memcpy(ctx->input,seed,n);
    ctx->input[n]=domain;ctx->input_len=n+1;ctx->suite=suite;return 0;
}

int pqc_triq128_xof_bytes(pqc_triq128_xof *ctx,uint8_t *out,size_t n)
{
    if(!ctx||(!out&&n)||n>4096)return -1;
    if(pqc_ngcc_xof_range(out,n,ctx->input,ctx->input_len,ctx->offset))return -1;
    if(ctx->suite==PQC_TRIQ128_KEX)ctx->offset+=(n+7)&~(size_t)7;
    else {
        /* Reproduce the submitted 1024-byte cache without retaining it or
         * branching on its secret-dependent remaining byte count. */
        uint32_t hit=(uint32_t)(n<=ctx->cached),mask=0u-hit;
        size_t taken=(ctx->cached&~mask)|((uint32_t)n&mask);
        size_t remain=n-taken;
        ctx->offset+=taken+((remain+7)&~(size_t)7);
        ctx->cached=((ctx->cached-(uint32_t)n)&mask)|(1024u&~mask);
    }
    return 0;
}

int pqc_triq128_hash(unsigned suite,uint8_t *out,size_t n,const uint8_t *in,size_t inlen,uint8_t domain)
{
    uint8_t message[4120],digest[32];int rc=-1;
    if(suite>1||!out||!in||n>32||inlen>=sizeof(message))return -1;
    memcpy(message,in,inlen);message[inlen]=domain;
    if(suite==PQC_TRIQ128_KEM) {
        rc=sm3hash(256,message,(inlen+1)*8,digest);
        if(!rc)memcpy(out,digest,n);
    } else rc=pseudoXOF(n*8,message,(inlen+1)*8,out);
    pqc_secure_clear(message,sizeof(message));pqc_secure_clear(digest,sizeof(digest));return rc?-1:0;
}
