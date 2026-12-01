#include "../../alg/ngcc_scabbard/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Scabbard contracts line %d\n",__LINE__);return 1;}}while(0)
static unsigned counter;
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{
    if(ctx)return -1;
    for(size_t i=0;i<n;++i){counter=counter*1664525u+1013904223u;out[i]=(uint8_t)(counter>>24);}
    return 0;
}
static int filled(const uint8_t *p,size_t n,uint8_t v)
{for(size_t i=0;i<n;++i)if(p[i]!=v)return 0;return 1;}
int main(void)
{
    uint8_t pk[752],sk[1072],ct[776],ss[32],got[32],fallback[32],expected[16];
    const unsigned positions[]={0,1,79,80,359,719,720,739,759};
    for(unsigned trial=0;trial<24;++trial){
        counter=trial+17;
        memset(pk,0xa5,sizeof(pk));memset(sk,0xa5,sizeof(sk));memset(ct,0xa5,sizeof(ct));memset(ss,0xa5,sizeof(ss));memset(got,0xa5,sizeof(got));
        CHECK(!pqc_scabbard_keypair_with_rng(pk,736,sk,1056,random_bytes,NULL));
        CHECK(!pqc_scabbard_encaps_with_rng(ct,760,ss,16,pk,736,random_bytes,NULL));
        CHECK(!pqc_scabbard_decaps_checked(got,16,ct,760,sk,1056)&&!memcmp(got,ss,16));
        CHECK(filled(pk+736,16,0xa5)&&filled(sk+1056,16,0xa5)&&filled(ct+760,16,0xa5)&&filled(ss+16,16,0xa5)&&filled(got+16,16,0xa5));
        for(unsigned j=0;j<sizeof(positions)/sizeof(positions[0]);++j){
            ct[positions[j]]^=1;
            CHECK(!pqc_scabbard_decaps_checked(got,16,ct,760,sk,1056));
            memcpy(fallback,sk+1040,16);
            CHECK(!pseudoXOF(128,ct,760*8,fallback+16)&&!pseudoXOF(128,fallback,256,expected));
            CHECK(!memcmp(got,expected,16)&&memcmp(got,ss,16));ct[positions[j]]^=1;
        }
    }
    const size_t wrong[]={0,1,SIZE_MAX};
    memset(got,0xa5,sizeof(got));
    for(unsigned i=0;i<3;++i){
        CHECK(pqc_scabbard_decaps_checked(got,wrong[i],ct,760,sk,1056)==-1);
        CHECK(pqc_scabbard_decaps_checked(got,16,ct,wrong[i],sk,1056)==-1);
        CHECK(pqc_scabbard_decaps_checked(got,16,ct,760,sk,wrong[i])==-1);
    }
    CHECK(pqc_scabbard_decaps_checked(got,16,ct,759,sk,1056)==-1);
    CHECK(pqc_scabbard_decaps_checked(got,16,ct,761,sk,1056)==-1);
    CHECK(pqc_scabbard_decaps_checked(got,16,ct,760,sk,1055)==-1);
    CHECK(pqc_scabbard_decaps_checked(got,16,ct,760,sk,1057)==-1);
    CHECK(pqc_scabbard_decaps_checked(NULL,16,ct,760,sk,1056)==-1);
    CHECK(pqc_scabbard_decaps_checked(got,16,NULL,760,sk,1056)==-1);
    CHECK(pqc_scabbard_decaps_checked(got,16,ct,760,NULL,1056)==-1);
    CHECK(filled(got,sizeof(got),0xa5));
    memset(pk,0xa5,sizeof(pk));memset(sk,0xa5,sizeof(sk));memset(ct,0xa5,sizeof(ct));memset(ss,0xa5,sizeof(ss));
    for(unsigned i=0;i<3;++i){
        CHECK(pqc_scabbard_keypair_with_rng(pk,wrong[i],sk,1056,random_bytes,NULL)==-1);
        CHECK(pqc_scabbard_keypair_with_rng(pk,736,sk,wrong[i],random_bytes,NULL)==-1);
        CHECK(pqc_scabbard_encaps_with_rng(ct,wrong[i],ss,16,pk,736,random_bytes,NULL)==-1);
        CHECK(pqc_scabbard_encaps_with_rng(ct,760,ss,wrong[i],pk,736,random_bytes,NULL)==-1);
        CHECK(pqc_scabbard_encaps_with_rng(ct,760,ss,16,pk,wrong[i],random_bytes,NULL)==-1);
    }
    CHECK(pqc_scabbard_keypair_with_rng(NULL,736,sk,1056,random_bytes,NULL)==-1);
    CHECK(pqc_scabbard_keypair_with_rng(pk,736,NULL,1056,random_bytes,NULL)==-1);
    CHECK(pqc_scabbard_encaps_with_rng(NULL,760,ss,16,pk,736,random_bytes,NULL)==-1);
    CHECK(pqc_scabbard_encaps_with_rng(ct,760,NULL,16,pk,736,random_bytes,NULL)==-1);
    CHECK(pqc_scabbard_encaps_with_rng(ct,760,ss,16,NULL,736,random_bytes,NULL)==-1);
    CHECK(pqc_scabbard_encaps_with_rng(ct,760,ss,16,pk,735,random_bytes,NULL)==-1);
    CHECK(pqc_scabbard_encaps_with_rng(ct,760,ss,16,pk,737,random_bytes,NULL)==-1);
    CHECK(filled(pk,sizeof(pk),0xa5)&&filled(sk,sizeof(sk),0xa5)&&filled(ct,sizeof(ct),0xa5)&&filled(ss,sizeof(ss),0xa5));
    CHECK(pqc_scabbard_keypair_with_rng(pk,736,sk,1056,random_bytes,&counter)==-1);
    CHECK(filled(pk,736,0)&&filled(sk,1056,0)&&filled(pk+736,16,0xa5)&&filled(sk+1056,16,0xa5));
    CHECK(pqc_scabbard_encaps_with_rng(ct,760,ss,16,pk,736,random_bytes,&counter)==-1);
    CHECK(filled(ct,760,0)&&filled(ss,16,0)&&filled(ct+760,16,0xa5)&&filled(ss+16,16,0xa5));
    puts("Scabbard:24 roundtrips,216 exact implicit rejections, length/pointer/guard and RNG-error contracts passed");return 0;
}
