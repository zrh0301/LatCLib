#include "internal.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_hare_hash(uint8_t *out,size_t n,uint8_t tag,const uint8_t *a,size_t an,const uint8_t *b,size_t bn,const uint8_t *c,size_t cn)
{
    uint8_t input[4721];size_t length=1+an+bn+cn;if(length>sizeof input)return -1;
    input[0]=tag;if(an)memcpy(input+1,a,an);if(bn)memcpy(input+1+an,b,bn);if(cn)memcpy(input+1+an+bn,c,cn);
    int rc=pseudoXOF(n*8,input,length*8,out);pqc_secure_clear(input,sizeof input);return rc?-1:0;
}
int pqc_hare_stream_init(pqc_ngcc_xof *ctx,const uint8_t seed[16])
{uint8_t input[17];input[0]=0xb1;memcpy(input+1,seed,16);int rc=pqc_ngcc_xof_init(ctx,input,17);pqc_secure_clear(input,sizeof input);return rc;}
static void write_support(uint64_t out[327],const uint32_t *support,unsigned weight)
{
    memset(out,0,327*sizeof *out);
    for(unsigned word=0;word<327;++word){uint64_t value=0;for(unsigned i=0;i<weight;++i)value|=(UINT64_C(1)<<(support[i]&63))&-(uint64_t)(word==(support[i]>>6));out[word]=value;}
}
int pqc_hare_sample1(pqc_ngcc_xof *ctx,uint64_t out[327],unsigned weight)
{
    uint32_t support[145];uint8_t bytes[435];size_t used=3*weight;unsigned count=0,draws=0;int rc=0;
    if(weight>145)return -1;
    while(count<weight&&!rc){
        if(++draws>65536){rc=-1;break;}
        if(used==3*weight){rc=pqc_ngcc_xof_bytes(ctx,bytes,3*weight);used=0;if(rc)break;}
        uint32_t x=((uint32_t)bytes[used]<<16)|((uint32_t)bytes[used+1]<<8)|bytes[used+2];used+=3;
        if(x>=UTILS_REJECTION_THRESHOLD)continue;
        x%=20899;unsigned duplicate=0;for(unsigned i=0;i<count;++i)duplicate|=support[i]==x;
        if(!duplicate)support[count++]=x;
    }
    if(!rc)write_support(out,support,weight);
    pqc_secure_clear(support,sizeof support);pqc_secure_clear(bytes,sizeof bytes);return rc;
}
int pqc_hare_sample2(pqc_ngcc_xof *ctx,uint64_t out[327],unsigned weight)
{
    uint8_t bytes[580];uint32_t support[145];if(weight>145)return -1;int rc=pqc_ngcc_xof_bytes(ctx,bytes,4*weight);
    if(!rc){
        for(unsigned i=0;i<weight;++i){uint32_t x=(uint32_t)bytes[4*i]|((uint32_t)bytes[4*i+1]<<8)|((uint32_t)bytes[4*i+2]<<16)|((uint32_t)bytes[4*i+3]<<24);support[i]=i+(uint32_t)(((uint64_t)x*(20899-i))>>32);}
        for(unsigned i=weight;i-->0;){unsigned found=0;for(unsigned j=i+1;j<weight;++j)found|=support[j]==support[i];uint32_t mask=-(uint32_t)found;support[i]=(mask&i)|(~mask&support[i]);}
        write_support(out,support,weight);
    }
    pqc_secure_clear(support,sizeof support);pqc_secure_clear(bytes,sizeof bytes);return rc;
}
void pqc_hare_store(uint8_t *out,const uint64_t *in,size_t bytes)
{for(size_t i=0;i<bytes;++i)out[i]=(uint8_t)(in[i/8]>>(8*(i%8)));}
void pqc_hare_load(uint64_t *out,const uint8_t *in,size_t bytes,size_t words)
{memset(out,0,words*sizeof *out);for(size_t i=0;i<bytes;++i)out[i/8]|=(uint64_t)in[i]<<(8*(i%8));}
int pqc_hare_uniform(pqc_ngcc_xof *ctx,uint64_t out[327])
{uint8_t bytes[2613];int rc=pqc_ngcc_xof_bytes(ctx,bytes,2613);if(!rc){pqc_hare_load(out,bytes,2613,327);out[326]&=(UINT64_C(1)<<35)-1;}pqc_secure_clear(bytes,sizeof bytes);return rc;}
void pqc_hare_ct_encode(uint8_t ct[4688],const ciphertext_kem_t *c)
{
    pqc_hare_store(ct,c->c_pke.u,2613);memset(ct+2613,0,2059);
    for(unsigned i=0;i<16441;++i)ct[2613+i/8]|=(uint8_t)(((c->c_pke.m_tilde[i/64]>>(i%64))&1)<<(i%8));
    for(unsigned i=0;i<29;++i)ct[2613+(16441+i)/8]|=(uint8_t)(((c->c_pke.v2[0]>>i)&1)<<((16441+i)%8));
    memcpy(ct+4672,c->salt,16);
}
void pqc_hare_ct_decode(ciphertext_kem_t *c,const uint8_t ct[4688])
{
    memset(c,0,sizeof *c);pqc_hare_load(c->c_pke.u,ct,2613,327);c->c_pke.u[326]&=(UINT64_C(1)<<35)-1;
    for(unsigned i=0;i<16441;++i)c->c_pke.m_tilde[i/64]|=(uint64_t)((ct[2613+i/8]>>(i%8))&1)<<(i%64);
    for(unsigned i=0;i<29;++i)c->c_pke.v2[0]|=(uint64_t)((ct[2613+(16441+i)/8]>>((16441+i)%8))&1)<<i;
    memcpy(c->salt,ct+4672,16);
}
