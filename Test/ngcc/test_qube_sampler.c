/* Independent prefix/bit oracle: no production sampling helpers. */
#include "../../alg/ngcc_qube/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"QUBE sampler line %d\n",__LINE__);return 1;}}while(0)
static unsigned oracle(uint64_t out[205],const uint8_t *bytes,uint64_t *offset,unsigned weight)
{
    unsigned used=0,count=0;memset(out,0,205*sizeof *out);
    while(count<weight){uint32_t candidate=0;for(unsigned bit=0;bit<14;++bit){uint64_t at=*offset+bit;candidate|=((bytes[at/8]>>(at%8))&1U)<<bit;}*offset+=14;++used;
        if(candidate<13109&&!(out[candidate/64]&(UINT64_C(1)<<(candidate%64)))){out[candidate/64]|=UINT64_C(1)<<(candidate%64);++count;}}
    return used;
}
int main(void)
{
    uint8_t seed[16],prefix[4096];uint64_t got[205],expected[205];unsigned cases=0,smallest=1000,largest=0;
    const unsigned weights[]={76,74,74,29,29,83,27,1};
    for(unsigned trial=0;trial<128;++trial){
        for(unsigned i=0;i<16;++i)seed[i]=(uint8_t)(trial*17+i*31);
        pqc_qube_stream ctx;pqc_qube_stream_init(&ctx,seed);CHECK(!pseudoXOF(sizeof prefix*8,ctx.framed,17*8,prefix));
        ctx.bit_offset=trial%8;uint64_t offset=ctx.bit_offset;
        for(unsigned j=0;j<8;++j){unsigned proposals=oracle(expected,prefix,&offset,weights[j]);if(proposals<smallest)smallest=proposals;if(proposals>largest)largest=proposals;
            CHECK(!pqc_qube_sample(&ctx,got,weights[j]));CHECK(ctx.bit_offset==offset&&!memcmp(got,expected,sizeof got));++cases;}
    }
    pqc_qube_stream ctx,before;pqc_qube_stream_init(&ctx,seed);before=ctx;memset(got,0xa5,sizeof got);
    CHECK(pqc_qube_sample(&ctx,got,0));CHECK(pqc_qube_sample(&ctx,got,84));CHECK(!memcmp(&ctx,&before,sizeof ctx));
    ctx.bit_offset=UINT64_MAX;CHECK(pqc_qube_sample(&ctx,got,76));CHECK(ctx.bit_offset==UINT64_MAX);
    for(unsigned i=0;i<205;++i)CHECK(got[i]==UINT64_C(0xa5a5a5a5a5a5a5a5));
    CHECK(pqc_qube_sample(NULL,got,76));CHECK(pqc_qube_sample(&ctx,NULL,76));
    printf("QUBE sampler: %u prefix/bit/weight cases, original variable draws %u..%u versus fixed 256, boundary guards passed\n",cases,smallest,largest);return 0;
}
