/* QUBE-128 reference: SM3 suffix domains and little-significance-first bits. */
#include "internal.h"
#include "ngcc/xof.h"
#include "sym/sm3.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_qube_hash(uint8_t *out,size_t n,uint8_t domain,const uint8_t *a,size_t an,const uint8_t *b,size_t bn,const uint8_t *c,size_t cn)
{
    sm3_ctx ctx;uint8_t digest[32];
    if(!out||n>32||(!a&&an)||(!b&&bn)||(!c&&cn))return -1;
    int rc=sm3_init(&ctx)==1?0:-1;
    if(!rc&&an)rc=sm3_update(&ctx,a,an)==1?0:-1;
    if(!rc&&bn)rc=sm3_update(&ctx,b,bn)==1?0:-1;
    if(!rc&&cn)rc=sm3_update(&ctx,c,cn)==1?0:-1;
    if(!rc)rc=sm3_update(&ctx,&domain,1)==1?0:-1;
    if(!rc)rc=sm3_final(digest,&ctx)==1?0:-1;
    if(!rc)memcpy(out,digest,n);
    pqc_secure_clear(&ctx,sizeof ctx);pqc_secure_clear(digest,sizeof digest);return rc;
}
void pqc_qube_stream_init(pqc_qube_stream *ctx,const uint8_t seed[16])
{memcpy(ctx->framed,seed,16);ctx->framed[16]=5;ctx->bit_offset=0;}
void pqc_qube_store(uint8_t *out,const uint64_t *in,size_t bytes)
{for(size_t i=0;i<bytes;++i)out[i]=(uint8_t)(in[i/8]>>(8*(i%8)));}
void pqc_qube_load(uint64_t *out,const uint8_t *in,size_t bytes,size_t words)
{memset(out,0,words*sizeof *out);for(size_t i=0;i<bytes;++i)out[i/8]|=(uint64_t)in[i]<<(8*(i%8));}
int pqc_qube_public_h(uint64_t h1[205],uint64_t h2[205],const uint8_t seed[16])
{
    pqc_ngcc_xof xof;uint8_t framed[17],bytes[1639];memcpy(framed,seed,16);framed[16]=5;
    int rc=pqc_ngcc_xof_init(&xof,framed,17);
    if(!rc)rc=pqc_ngcc_xof_bytes(&xof,bytes,1639);
    if(!rc){pqc_qube_load(h1,bytes,1639,205);h1[204]&=(UINT64_C(1)<<53)-1;rc=pqc_ngcc_xof_bytes(&xof,bytes,1639);}
    if(!rc){pqc_qube_load(h2,bytes,1639,205);h2[204]&=(UINT64_C(1)<<53)-1;}
    pqc_ngcc_xof_clear(&xof);pqc_secure_clear(framed,sizeof framed);pqc_secure_clear(bytes,sizeof bytes);return rc;
}
int pqc_qube_sample(pqc_qube_stream *ctx,uint64_t out[205],unsigned weight)
{
    uint8_t bytes[450];uint32_t support[83];unsigned count=0,used=0;
    if(!ctx||!out||weight<1||weight>83||ctx->bit_offset>UINT64_MAX-14*PQC_QUBE_PROPOSALS)return -1;
    int rc=pqc_ngcc_xof_range(bytes,sizeof bytes,ctx->framed,17,ctx->bit_offset/8);
    if(rc){pqc_secure_clear(bytes,sizeof bytes);return -1;}
    for(unsigned j=0;j<weight;++j)support[j]=UINT32_MAX;
    /* All draws, scans and addresses have public bounds. The consumed bit
     * position still matches the reference's first required distinct draws. */
    for(unsigned i=0;i<PQC_QUBE_PROPOSALS;++i){
        unsigned byte=(14*i)/8,shift=(14*i)%8+(unsigned)(ctx->bit_offset%8);
        uint32_t candidate=((uint32_t)bytes[byte]|((uint32_t)bytes[byte+1]<<8)|((uint32_t)bytes[byte+2]<<16)|((uint32_t)bytes[byte+3]<<24))>>shift;
        candidate&=16383;unsigned duplicate=0;
        for(unsigned j=0;j<weight;++j)duplicate|=support[j]==candidate;
        unsigned pending=count<weight,accept=pending&(candidate<13109)&(duplicate^1U);
        used+=pending;
        for(unsigned j=0;j<weight;++j){uint32_t mask=-(uint32_t)(accept&(count==j));support[j]=(support[j]&~mask)|(candidate&mask);}
        count+=accept;
    }
    if(count==weight){
        for(unsigned word=0;word<205;++word){uint64_t v=0;for(unsigned j=0;j<weight;++j)v|=(UINT64_C(1)<<(support[j]&63))&-(uint64_t)(word==(support[j]>>6));out[word]=v;}
        ctx->bit_offset+=14*used;
    }else rc=-1;
    pqc_secure_clear(bytes,sizeof bytes);pqc_secure_clear(support,sizeof support);return rc;
}
