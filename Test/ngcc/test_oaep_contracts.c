#include "../../alg/ngcc_oaep/internal.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"OAEP contract line %d\n",__LINE__);return 1;}}while(0)
static int bytes(void *s,uint8_t *o,size_t n){return get_random_number(s,o,n*8);}
static int filled(const uint8_t *s,size_t n,uint8_t c){for(size_t i=0;i<n;++i)if(s[i]!=c)return 0;return 1;}
int main(void)
{
    uint8_t pk[1053],sk[2138],ct[1085],original[1085],ss[32],got[32],seed[64]={17};DRNG_ctx rng;CHECK(!init_random_number(&rng,seed,64));
    CHECK(!pqc_oaep_keypair_with_rng(pk,1053,sk,2138,bytes,&rng));CHECK(!pqc_oaep_encaps_with_rng(ct,1085,ss,32,pk,1053,bytes,&rng));CHECK(!pqc_oaep_decaps_checked(got,32,ct,1085,sk,2138));CHECK(!memcmp(got,ss,32));memcpy(original,ct,1085);
    for(unsigned i=0;i<8;++i){memcpy(ct,original,1085);ct[1053]^=(uint8_t)(1U<<i);memset(got,0xa5,32);CHECK(pqc_oaep_decaps_checked(got,32,ct,1085,sk,2138)==-1);CHECK(filled(got,32,0));}
    for(unsigned trial=0;trial<36;++trial){if(trial<2)memset(ct,trial?0xff:0,1085);else if(trial<4){memcpy(ct,original,1085);ct[trial==2?0:1052]^=1;}else CHECK(!bytes(&rng,ct,1085));memset(got,0xa5,32);CHECK(pqc_oaep_decaps_checked(got,32,ct,1085,sk,2138)==-1);CHECK(filled(got,32,0));}
    memset(pk,0xff,1053);memset(ct,0xa5,1085);memset(ss,0xa5,32);CHECK(pqc_oaep_encaps_with_rng(ct,1085,ss,32,pk,1053,bytes,&rng)==-1);CHECK(filled(ct,1085,0)&&filled(ss,32,0));
    memset(pk,0xa5,1053);memset(sk,0xa5,2138);memset(ct,0xa5,1085);memset(ss,0xa5,32);
    CHECK(pqc_oaep_keypair_with_rng(pk,1052,sk,2138,bytes,&rng));CHECK(pqc_oaep_keypair_with_rng(pk,1053,sk,2137,bytes,&rng));CHECK(pqc_oaep_keypair_with_rng(NULL,1053,sk,2138,bytes,&rng));CHECK(pqc_oaep_keypair_with_rng(pk,1053,NULL,2138,bytes,&rng));
    CHECK(pqc_oaep_encaps_with_rng(ct,1084,ss,32,pk,1053,bytes,&rng));CHECK(pqc_oaep_encaps_with_rng(ct,1085,ss,31,pk,1053,bytes,&rng));CHECK(pqc_oaep_encaps_with_rng(ct,1085,ss,32,pk,1052,bytes,&rng));CHECK(pqc_oaep_encaps_with_rng(NULL,1085,ss,32,pk,1053,bytes,&rng));CHECK(pqc_oaep_encaps_with_rng(ct,1085,NULL,32,pk,1053,bytes,&rng));CHECK(pqc_oaep_encaps_with_rng(ct,1085,ss,32,NULL,1053,bytes,&rng));
    CHECK(pqc_oaep_decaps_checked(ss,31,ct,1085,sk,2138));CHECK(pqc_oaep_decaps_checked(ss,32,ct,1084,sk,2138));CHECK(pqc_oaep_decaps_checked(ss,32,ct,1085,sk,2137));CHECK(pqc_oaep_decaps_checked(NULL,32,ct,1085,sk,2138));CHECK(pqc_oaep_decaps_checked(ss,32,NULL,1085,sk,2138));CHECK(pqc_oaep_decaps_checked(ss,32,ct,1085,NULL,2138));CHECK(filled(pk,1053,0xa5)&&filled(sk,2138,0xa5)&&filled(ct,1085,0xa5)&&filled(ss,32,0xa5));
    const pqc_kem *a=pqc_ngcc_oaep_algorithm();CHECK(a->public_key_bytes==1053&&a->secret_key_bytes==2138&&a->ciphertext_bytes==1085&&a->shared_secret_bytes==32);CHECK(!a->keypair(pk,sk));CHECK(!a->encaps(ct,ss,pk));CHECK(!a->decaps(got,ct,sk));CHECK(!memcmp(ss,got,32));
    puts("OAEP648-fixed: uniform rejection for8tag planes/36 malformedct, invalidpk/length guards andOS RNG passed");return 0;
}
