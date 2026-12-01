/* A deliberately variable-work transcription of the submitted sampling
 * algorithm is a test oracle; it is never linked into library code. */
#include "../../src/ngcc/triq128/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"TriQ sampler line %d\n",__LINE__);return 1;}}while(0)
static unsigned calls,zero_stream;
int __real_pqc_ngcc_xof_range(uint8_t*,size_t,const uint8_t*,size_t,uint64_t);
int __wrap_pqc_ngcc_xof_range(uint8_t *o,size_t n,const uint8_t *m,size_t mn,uint64_t at)
{
    ++calls;if(zero_stream){memset(o,0,n);return 0;}
    return __real_pqc_ngcc_xof_range(o,n,m,mn,at);
}
static unsigned oracle_calls;
static int original_bytes(pqc_triq128_xof *s,uint8_t *out,unsigned n)
{
    size_t total=(size_t)s->offset+n+8;uint8_t *buf=malloc(total);if(!buf)return -1;
    ++oracle_calls;
    int rc=pseudoXOF(total*8,s->input,s->input_len*8,buf);
    if(!rc)memcpy(out,buf+s->offset,n);
    free(buf);if(rc)return -1;
    if(s->suite) s->offset+=(n+7u)&~7u;
    else if(n<=s->cached){s->offset+=n;s->cached-=n;}
    else {s->offset+=s->cached+((n-s->cached+7u)&~7u);s->cached=1024;}
    return 0;
}
static void original_write(uint64_t *out,const uint32_t *support,unsigned w)
{memset(out,0,VEC_N_SIZE_64*8);for(unsigned i=0;i<w;++i)out[support[i]/64]|=UINT64_C(1)<<(support[i]%64);}
static int original_secret(pqc_triq128_xof *s,uint64_t *out,unsigned w)
{
    uint32_t support[106];uint8_t bytes[318];unsigned count=0,j=3*w,blocks=0;
    while(count<w) {
        if(j==3*w){if(++blocks>8||original_bytes(s,bytes,3*w))return -1;j=0;}
        uint32_t x=((uint32_t)bytes[j]<<16)|((uint32_t)bytes[j+1]<<8)|bytes[j+2];j+=3;
        if(x>=UTILS_REJECTION_THRESHOLD)continue;
        x%=PARAM_N;unsigned duplicate=0;for(unsigned k=0;k<count;++k)duplicate|=support[k]==x;
        if(!duplicate)support[count++]=x;
    }
    original_write(out,support,w);return 0;
}
static int original_support(pqc_triq128_xof *s,uint32_t *support,unsigned w)
{
    uint8_t bytes[424];if(original_bytes(s,bytes,4*w))return -1;
    for(unsigned i=0;i<w;++i){uint32_t x=(uint32_t)bytes[4*i]|((uint32_t)bytes[4*i+1]<<8)|((uint32_t)bytes[4*i+2]<<16)|((uint32_t)bytes[4*i+3]<<24);support[i]=i+(uint32_t)(((uint64_t)x*(PARAM_N-i))>>32);}
    for(int i=(int)w-2;i>=0;--i)for(unsigned j=i+1;j<w;++j)if(support[j]==support[i]){support[i]=(unsigned)i;break;}
    return 0;
}
static int original_bd(pqc_triq128_xof *s,uint64_t *out,unsigned w)
{
    uint32_t support[106];
    for(unsigned iter=0;iter<256;++iter) {
        if(original_support(s,support,w))return -1;
        unsigned reject=0;
        for(unsigned i=0;i<w;++i){unsigned count=0;for(unsigned j=0;j<w;++j)count+=((support[j]+PARAM_N-support[i])%PARAM_N)<384;reject|=count>7;}
        if(!reject){original_write(out,support,w);return 0;}
    }
    return -1;
}
static int same_position(const pqc_triq128_xof *a,const pqc_triq128_xof *b)
{return a->offset==b->offset&&a->cached==b->cached;}
int main(void)
{
    uint8_t seed[16]={0};uint64_t actual[VEC_N_SIZE_64],expected[VEC_N_SIZE_64];
    unsigned min_calls=1000,max_calls=0;
    for(unsigned suite=0;suite<2;++suite)for(unsigned i=0;i<64;++i) {
        seed[0]=(uint8_t)i;pqc_triq128_xof a,b;
        CHECK(!pqc_triq128_xof_init(&a,suite,seed,16,1));b=a;
        for(unsigned repeat=0;repeat<2;++repeat) {
            calls=oracle_calls=0;CHECK(!pqc_triq128_sample_secret(&a,actual,67)&&calls==8&&!original_secret(&b,expected,67));
            CHECK(!memcmp(actual,expected,sizeof(actual))&&same_position(&a,&b));
            if(oracle_calls<min_calls)min_calls=oracle_calls;
            if(oracle_calls>max_calls)max_calls=oracle_calls;
        }
        if(i<8)for(unsigned repeat=0;repeat<2;++repeat) {
            calls=0;CHECK(!pqc_triq128_sample_bd(&a,actual,67)&&calls==256&&!original_bd(&b,expected,67));
            CHECK(!memcmp(actual,expected,sizeof(actual))&&same_position(&a,&b));
        }
    }
    CHECK(min_calls<max_calls);
    for(unsigned suite=0;suite<2;++suite) {
        pqc_triq128_xof a,b;CHECK(!pqc_triq128_xof_init(&a,suite,seed,16,1));b=a;
        memset(actual,0xa5,sizeof(actual));memcpy(expected,actual,sizeof(actual));zero_stream=1;calls=0;
        CHECK(pqc_triq128_sample_secret(&a,actual,67)!=0&&calls==8&&!memcmp(actual,expected,sizeof(actual))&&!memcmp(&a,&b,sizeof(a)));
        calls=0;CHECK(pqc_triq128_sample_bd(&a,actual,67)!=0&&calls==256&&!memcmp(actual,expected,sizeof(actual))&&!memcmp(&a,&b,sizeof(a)));
        zero_stream=0;
    }
    printf("TriQ samplers: 256 original secret-support comparisons, 32 density comparisons, fixed 8/256 XOF calls; original secret calls %u..%u; exhaustion rejected\n",min_calls,max_calls);return 0;
}
