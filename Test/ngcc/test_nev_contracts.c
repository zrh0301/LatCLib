#include "../../alg/ngcc_nev/internal.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <string.h>
#define CHECK(c) do {if(!(c)){fprintf(stderr,"NEV KEM contract line %d\n",__LINE__);return 1;}} while(0)
static int random_bytes(void *ctx,uint8_t *out,size_t n){return get_random_number(ctx,out,n*8);}
static int same(const uint8_t *p,size_t n,uint8_t c){for(size_t i=0;i<n;++i)if(p[i]!=c)return 0;return 1;}
int main(void)
{
    DRNG_ctx rng;uint8_t seed[64]={37},pk[672],sk[1360],ct[672],ss[16],out[16],bad[1360],p[672],s[1360],c[672];
    CHECK(!init_random_number(&rng,seed,64));
    CHECK(!pqc_nev_kem_keypair_with_rng(pk,672,sk,1360,random_bytes,&rng));
    CHECK(!pqc_nev_kem_encaps_with_rng(ct,672,ss,16,pk,672,random_bytes,&rng));
    CHECK(!pqc_nev_kem_decaps_checked(out,16,ct,672,sk,1360)&&!memcmp(ss,out,16));
    const size_t lengths[]={0,1,671,673,SIZE_MAX};
    for(unsigned i=0;i<sizeof(lengths)/sizeof(lengths[0]);++i){
        memset(p,0xa5,sizeof(p));memset(s,0xa5,sizeof(s));memset(c,0xa5,sizeof(c));memset(out,0xa5,sizeof(out));
        CHECK(pqc_nev_kem_keypair_with_rng(p,lengths[i],s,1360,random_bytes,&rng)==-1);
        CHECK(pqc_nev_kem_encaps_with_rng(c,672,out,16,pk,lengths[i],random_bytes,&rng)==-1);
        CHECK(pqc_nev_kem_decaps_checked(out,16,ct,lengths[i],sk,1360)==-1);
        CHECK(same(p,672,0xa5)&&same(s,1360,0xa5)&&same(c,672,0xa5)&&same(out,16,0xa5));
    }
    CHECK(pqc_nev_kem_keypair_with_rng(p,672,s,1359,random_bytes,&rng)==-1);
    CHECK(pqc_nev_kem_decaps_checked(out,16,ct,672,sk,1359)==-1);
    CHECK(pqc_nev_kem_decaps_checked(out,15,ct,672,sk,1360)==-1&&same(out,16,0xa5));
    CHECK(pqc_nev_kem_encaps_with_rng(c,671,out,16,pk,672,random_bytes,&rng)==-1);
    CHECK(pqc_nev_kem_encaps_with_rng(c,672,out,15,pk,672,random_bytes,&rng)==-1);
    CHECK(pqc_nev_kem_keypair_with_rng(NULL,672,s,1360,random_bytes,&rng)==-1);
    CHECK(pqc_nev_kem_keypair_with_rng(p,672,NULL,1360,random_bytes,&rng)==-1);
    CHECK(pqc_nev_kem_encaps_with_rng(c,672,out,16,NULL,672,random_bytes,&rng)==-1);
    CHECK(pqc_nev_kem_decaps_checked(out,16,NULL,672,sk,1360)==-1);
    CHECK(pqc_nev_kem_decaps_checked(out,16,ct,672,NULL,1360)==-1);
    CHECK(pqc_nev_kem_decaps_checked(NULL,16,ct,672,sk,1360)==-1);
    for(unsigned i=0;i<672;++i){
        memcpy(c,ct,672);c[i]^=1;memset(out,0xa5,16);
        CHECK(pqc_nev_kem_decaps_checked(out,16,c,672,sk,1360)==-1&&same(out,16,0));
    }
    memcpy(bad,sk,1360);bad[1359]^=1;
    CHECK(pqc_nev_kem_decaps_checked(out,16,ct,672,bad,1360)==-1&&same(out,16,0));
    memset(bad,0xff,1360);memset(c,0xa5,672);memset(out,0xa5,16);
    CHECK(pqc_nev_kem_encaps_with_rng(c,672,out,16,bad,672,random_bytes,&rng)==-1&&same(out,16,0xa5)&&same(c,672,0xa5));
    CHECK(pqc_nev_kem_decaps_checked(out,16,ct,672,bad,1360)==-1&&same(out,16,0));
    const pqc_kem *kem=pqc_ngcc_nev_algorithm();
    CHECK(kem->public_key_bytes==672&&kem->secret_key_bytes==1360&&kem->ciphertext_bytes==672&&kem->shared_secret_bytes==16);
    CHECK(!kem->keypair(pk,sk)&&!kem->encaps(ct,ss,pk)&&!kem->decaps(out,ct,sk)&&!memcmp(ss,out,16));
    puts("NEV KEM: lengths/NULL/canonical encodings, 672 explicit rejections and OS RNG roundtrip PASS");
    return 0;
}
