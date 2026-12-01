#include "../../alg/ngcc_viper/internal.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"Viper contract line %d\n",__LINE__); return 1; } } while (0)
static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int filled(const uint8_t *p, size_t n, uint8_t value)
{ for (size_t i=0;i<n;++i) if (p[i]!=value) return 0; return 1; }
int main(void)
{
    uint8_t pk[608],sk[1424],ct[736],ss[16],got[16],again[16],fallback[48],expected[16];
    uint8_t seed[64]={1}; DRNG_ctx rng;
    CHECK(!init_random_number(&rng,seed,sizeof(seed)));
    CHECK(!pqc_viper_keypair_with_rng(pk,608,sk,1424,random_bytes,&rng));
    CHECK(!pqc_viper_encaps_with_rng(ct,736,ss,16,pk,608,random_bytes,&rng));
    CHECK(!pqc_viper_decaps_checked(got,16,ct,736,sk,1424)); CHECK(!memcmp(got,ss,16));
    ct[0]^=1;
    CHECK(!pqc_viper_decaps_checked(got,16,ct,736,sk,1424));
    CHECK(!pqc_viper_decaps_checked(again,16,ct,736,sk,1424));
    CHECK(!memcmp(got,again,16)); CHECK(memcmp(got,ss,16));
    memcpy(fallback,sk+1408,16);
    CHECK(!pqc_viper_xof(fallback+16,32,ct,736,128));
    CHECK(!pqc_viper_xof(expected,16,fallback,48,128));CHECK(!memcmp(got,expected,16));
    /* Length rejection must precede any buffer use and leave outputs untouched. */
    memset(pk,0xa5,sizeof(pk)); memset(sk,0xa5,sizeof(sk));
    memset(ct,0xa5,sizeof(ct)); memset(ss,0xa5,sizeof(ss));
    CHECK(pqc_viper_keypair_with_rng(pk,607,sk,1424,random_bytes,&rng));
    CHECK(pqc_viper_keypair_with_rng(pk,608,sk,1423,random_bytes,&rng));
    CHECK(pqc_viper_keypair_with_rng(NULL,608,sk,1424,random_bytes,&rng));
    CHECK(pqc_viper_keypair_with_rng(pk,608,NULL,1424,random_bytes,&rng));
    CHECK(pqc_viper_encaps_with_rng(ct,735,ss,16,pk,608,random_bytes,&rng));
    CHECK(pqc_viper_encaps_with_rng(ct,736,ss,15,pk,608,random_bytes,&rng));
    CHECK(pqc_viper_encaps_with_rng(ct,736,ss,16,pk,607,random_bytes,&rng));
    CHECK(pqc_viper_encaps_with_rng(ct,736,ss,16,NULL,608,random_bytes,&rng));
    CHECK(pqc_viper_encaps_with_rng(NULL,736,ss,16,pk,608,random_bytes,&rng));
    CHECK(pqc_viper_encaps_with_rng(ct,736,NULL,16,pk,608,random_bytes,&rng));
    CHECK(pqc_viper_decaps_checked(ss,15,ct,736,sk,1424));
    CHECK(pqc_viper_decaps_checked(ss,16,ct,735,sk,1424));
    CHECK(pqc_viper_decaps_checked(ss,16,ct,736,sk,1423));
    CHECK(pqc_viper_decaps_checked(NULL,16,ct,736,sk,1424));
    CHECK(pqc_viper_decaps_checked(ss,16,NULL,736,sk,1424));
    CHECK(pqc_viper_decaps_checked(ss,16,ct,736,NULL,1424));
    CHECK(filled(pk,608,0xa5)&&filled(sk,1424,0xa5)&&filled(ct,736,0xa5)&&filled(ss,16,0xa5));
    const pqc_kem *a=pqc_ngcc_viper_algorithm();
    CHECK(a&&a->public_key_bytes==608&&a->secret_key_bytes==1424&&a->ciphertext_bytes==736&&a->shared_secret_bytes==16);
    CHECK(!a->keypair(pk,sk)); CHECK(!a->encaps(ct,ss,pk));
    CHECK(!a->decaps(got,ct,sk)); CHECK(!memcmp(ss,got,16));
    puts("MAMBA-Viper-128: API lengths, OS RNG, exact implicit rejection passed");
    return 0;
}
