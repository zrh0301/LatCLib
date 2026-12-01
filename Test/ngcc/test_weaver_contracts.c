#include "../../alg/ngcc_weaver/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
static unsigned calls;static uint32_t state=9;
static int random_bytes(void*ctx,uint8_t*out,size_t n)
{(void)ctx;++calls;for(size_t i=0;i<n;++i){state=state*1664525u+1013904223u;out[i]=(uint8_t)(state>>24);}return 0;}
static int failed_random(void*c,uint8_t*out,size_t n){(void)c;(void)out;(void)n;++calls;return -1;}
static int filled(const uint8_t*p,size_t n,uint8_t x){for(size_t i=0;i<n;++i)if(p[i]!=x)return 0;return 1;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Weaver contracts line%d\n",__LINE__);return 1;}}while(0)
int main(void)
{
    uint8_t pk[752],sk[1776],ct[816],ss[16],got[16],bad[816],input[848],expected[16];
    CHECK(!pqc_weaver_keypair_with_rng(pk,752,sk,1776,random_bytes,NULL));
    CHECK(!pqc_weaver_encaps_with_rng(ct,816,ss,16,pk,752,random_bytes,NULL));
    CHECK(!pqc_weaver_decaps_checked(got,16,ct,816,sk,1776)&&!memcmp(ss,got,16));
    for(unsigned trial=0;trial<48;++trial){
        random_bytes(NULL,bad,816);memcpy(input,sk+1744,32);memcpy(input+32,bad,816);
        CHECK(!pseudoXOF(128,input,848*8,expected));
        CHECK(!pqc_weaver_decaps_checked(got,16,bad,816,sk,1776)&&!memcmp(got,expected,16));
    }
    memset(got,0xa5,16);memset(bad,0xa5,816);unsigned before=calls;
    CHECK(pqc_weaver_encaps_with_rng(bad,815,got,16,pk,752,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_encaps_with_rng(bad,816,got,17,pk,752,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_encaps_with_rng(bad,816,got,16,pk,751,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_encaps_with_rng(NULL,816,got,16,pk,752,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_encaps_with_rng(bad,816,NULL,16,pk,752,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_encaps_with_rng(bad,816,got,16,NULL,752,random_bytes,NULL)==-1);
    CHECK(calls==before&&filled(bad,816,0xa5)&&filled(got,16,0xa5));
    CHECK(pqc_weaver_decaps_checked(got,15,ct,816,sk,1776)==-1);
    CHECK(pqc_weaver_decaps_checked(got,16,ct,817,sk,1776)==-1);
    CHECK(pqc_weaver_decaps_checked(got,16,ct,816,sk,1775)==-1);
    CHECK(pqc_weaver_decaps_checked(NULL,16,ct,816,sk,1776)==-1);
    CHECK(pqc_weaver_decaps_checked(got,16,NULL,816,sk,1776)==-1);
    CHECK(pqc_weaver_decaps_checked(got,16,ct,816,NULL,1776)==-1);
    CHECK(filled(got,16,0xa5));memset(pk,0xa5,752);memset(sk,0xa5,1776);
    CHECK(pqc_weaver_keypair_with_rng(pk,753,sk,1776,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_keypair_with_rng(pk,752,sk,1775,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_keypair_with_rng(NULL,752,sk,1776,random_bytes,NULL)==-1);
    CHECK(pqc_weaver_keypair_with_rng(pk,752,NULL,1776,random_bytes,NULL)==-1);
    CHECK(calls==before&&filled(pk,752,0xa5)&&filled(sk,1776,0xa5));
    CHECK(pqc_weaver_keypair_with_rng(pk,752,sk,1776,failed_random,NULL)==-1&&filled(pk,752,0)&&filled(sk,1776,0));
    CHECK(pqc_weaver_encaps_with_rng(bad,816,got,16,pk,752,failed_random,NULL)==-1&&filled(bad,816,0)&&filled(got,16,0));
    const pqc_kem*api=pqc_ngcc_weaver_algorithm();CHECK(api->public_key_bytes==752&&api->secret_key_bytes==1776&&api->ciphertext_bytes==816&&api->shared_secret_bytes==16);
    CHECK(!api->keypair(pk,sk)&&!api->encaps(ct,ss,pk)&&!api->decaps(got,ct,sk)&&!memcmp(ss,got,16));
    puts("Weaver-fixed: honest/OS RNG,48 random ciphertext fallback contracts,16 pointer/length checks and2 RNG failures pass");return 0;
}
