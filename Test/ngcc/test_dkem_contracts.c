#include "../../alg/ngcc_dkem/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
static unsigned calls;static uint32_t random_state=7;
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{(void)ctx;++calls;for(size_t i=0;i<n;++i){random_state=random_state*1664525u+1013904223u;out[i]=(uint8_t)(random_state>>24);}return 0;}
static int failed_random(void *ctx,uint8_t *out,size_t n){(void)ctx;(void)out;(void)n;++calls;return -1;}
static int filled(const uint8_t *p,size_t n,uint8_t value)
{for(size_t i=0;i<n;++i)if(p[i]!=value)return 0;return 1;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"DKEM contracts line%d\n",__LINE__);return 1;}}while(0)
int main(void)
{
    uint8_t pk[800],sk[1600],ct[800],ss[32],got[32],mutated[800],input[64],expected[32];
    CHECK(!pqc_dkem_keypair_with_rng(pk,800,sk,1600,random_bytes,NULL));
    CHECK(!pqc_dkem_encaps_with_rng(ct,800,ss,32,pk,800,random_bytes,NULL));
    CHECK(!pqc_dkem_decaps_checked(got,32,ct,800,sk,1600)&&!memcmp(ss,got,32));
    for(unsigned trial=0;trial<64;++trial){
        random_bytes(NULL,mutated,800);memcpy(input,sk+1568,32);memcpy(input+32,mutated+768,32);
        CHECK(!sm3hash(256,input,512,expected));
        CHECK(!pqc_dkem_decaps_checked(got,32,mutated,800,sk,1600)&&!memcmp(expected,got,32));
    }
    memset(got,0xa5,32);memset(mutated,0xa5,800);unsigned before=calls;
    CHECK(pqc_dkem_encaps_with_rng(mutated,799,got,32,pk,800,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_encaps_with_rng(mutated,800,got,31,pk,800,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_encaps_with_rng(mutated,800,got,32,pk,801,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_encaps_with_rng(NULL,800,got,32,pk,800,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_encaps_with_rng(mutated,800,NULL,32,pk,800,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_encaps_with_rng(mutated,800,got,32,NULL,800,random_bytes,NULL)==-1);
    CHECK(calls==before&&filled(mutated,800,0xa5)&&filled(got,32,0xa5));
    CHECK(pqc_dkem_decaps_checked(got,31,ct,800,sk,1600)==-1);
    CHECK(pqc_dkem_decaps_checked(got,32,ct,799,sk,1600)==-1);
    CHECK(pqc_dkem_decaps_checked(got,32,ct,800,sk,1601)==-1);
    CHECK(pqc_dkem_decaps_checked(NULL,32,ct,800,sk,1600)==-1);
    CHECK(pqc_dkem_decaps_checked(got,32,NULL,800,sk,1600)==-1);
    CHECK(pqc_dkem_decaps_checked(got,32,ct,800,NULL,1600)==-1);
    CHECK(filled(got,32,0xa5));
    memset(pk,0xa5,800);memset(sk,0xa5,1600);
    CHECK(pqc_dkem_keypair_with_rng(pk,799,sk,1600,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_keypair_with_rng(pk,800,sk,1601,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_keypair_with_rng(NULL,800,sk,1600,random_bytes,NULL)==-1);
    CHECK(pqc_dkem_keypair_with_rng(pk,800,NULL,1600,random_bytes,NULL)==-1);
    CHECK(calls==before&&filled(pk,800,0xa5)&&filled(sk,1600,0xa5));
    CHECK(pqc_dkem_keypair_with_rng(pk,800,sk,1600,failed_random,NULL)==-1&&filled(pk,800,0)&&filled(sk,1600,0));
    CHECK(pqc_dkem_encaps_with_rng(mutated,800,got,32,pk,800,failed_random,NULL)==-1&&filled(mutated,800,0)&&filled(got,32,0));
    const pqc_kem *api=pqc_ngcc_dkem_algorithm();CHECK(api->public_key_bytes==800&&api->secret_key_bytes==1600&&api->ciphertext_bytes==800&&api->shared_secret_bytes==32);
    CHECK(!api->keypair(pk,sk)&&!api->encaps(ct,ss,pk)&&!api->decaps(got,ct,sk)&&!memcmp(ss,got,32));
    puts("DKEM: honest/OS RNG,64 random ciphertext fallback contracts,16 pointer/length contracts and2 RNG failures pass");return 0;
}
