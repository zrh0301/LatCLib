#include "../../alg/ngcc_qube/internal.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"QUBE contract line %d\n",__LINE__); return 1; } } while (0)
static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int filled(const uint8_t *p, size_t n, uint8_t value)
{ for (size_t i=0;i<n;++i) if (p[i]!=value) return 0; return 1; }
int main(void)
{
    uint8_t pk[3294],sk[3326],ct[3287],ss[16],got[16],again[16],fallback[16],expected[16];
    uint8_t seed[64]={1}; DRNG_ctx rng;
    CHECK(!init_random_number(&rng,seed,sizeof(seed)));
    CHECK(!pqc_qube_keypair_with_rng(pk,3294,sk,3326,random_bytes,&rng));
    CHECK(!pqc_qube_encaps_with_rng(ct,3287,ss,16,pk,3294,random_bytes,&rng));
    CHECK(!pqc_qube_decaps_checked(got,16,ct,3287,sk,3326)); CHECK(!memcmp(got,ss,16));
    ct[0]^=1;
    CHECK(!pqc_qube_decaps_checked(got,16,ct,3287,sk,3326));
    CHECK(!pqc_qube_decaps_checked(again,16,ct,3287,sk,3326));
    CHECK(!memcmp(got,again,16)); CHECK(memcmp(got,ss,16));
    CHECK(!pqc_qube_hash(fallback,16,2,sk+16,3294,NULL,0,NULL,0));
    CHECK(!pqc_qube_hash(expected,16,4,sk+3310,16,ct,3287,fallback,16));CHECK(!memcmp(got,expected,16));
    ct[0]^=1;ct[1638]^=0x80;
    CHECK(!pqc_qube_decaps_checked(got,16,ct,3287,sk,3326));
    CHECK(!pqc_qube_hash(expected,16,4,sk+3310,16,ct,3287,fallback,16));CHECK(!memcmp(got,expected,16));
    ct[1638]^=0x80;ct[3270]^=0x80;
    CHECK(!pqc_qube_decaps_checked(got,16,ct,3287,sk,3326));
    CHECK(!pqc_qube_hash(expected,16,4,sk+3310,16,ct,3287,fallback,16));CHECK(!memcmp(got,expected,16));
    for(unsigned trial=0;trial<34;++trial){
        if(trial<2)memset(ct,trial?0xff:0,sizeof ct);else CHECK(!random_bytes(&rng,ct,sizeof ct));
        CHECK(!pqc_qube_decaps_checked(got,16,ct,3287,sk,3326));
        CHECK(!pqc_qube_hash(expected,16,4,sk+3310,16,ct,3287,fallback,16));CHECK(!memcmp(got,expected,16));
    }
    /* Length rejection must precede any buffer use and leave outputs untouched. */
    memset(pk,0xa5,sizeof(pk)); memset(sk,0xa5,sizeof(sk));
    memset(ct,0xa5,sizeof(ct)); memset(ss,0xa5,sizeof(ss));
    CHECK(pqc_qube_keypair_with_rng(pk,3293,sk,3326,random_bytes,&rng));
    CHECK(pqc_qube_keypair_with_rng(pk,3294,sk,3325,random_bytes,&rng));
    CHECK(pqc_qube_keypair_with_rng(NULL,3294,sk,3326,random_bytes,&rng));
    CHECK(pqc_qube_keypair_with_rng(pk,3294,NULL,3326,random_bytes,&rng));
    CHECK(pqc_qube_encaps_with_rng(ct,3286,ss,16,pk,3294,random_bytes,&rng));
    CHECK(pqc_qube_encaps_with_rng(ct,3287,ss,15,pk,3294,random_bytes,&rng));
    CHECK(pqc_qube_encaps_with_rng(ct,3287,ss,16,pk,3293,random_bytes,&rng));
    CHECK(pqc_qube_encaps_with_rng(ct,3287,ss,16,NULL,3294,random_bytes,&rng));
    CHECK(pqc_qube_encaps_with_rng(NULL,3287,ss,16,pk,3294,random_bytes,&rng));
    CHECK(pqc_qube_encaps_with_rng(ct,3287,NULL,16,pk,3294,random_bytes,&rng));
    CHECK(pqc_qube_decaps_checked(ss,15,ct,3287,sk,3326));
    CHECK(pqc_qube_decaps_checked(ss,16,ct,3286,sk,3326));
    CHECK(pqc_qube_decaps_checked(ss,16,ct,3287,sk,3325));
    CHECK(pqc_qube_decaps_checked(NULL,16,ct,3287,sk,3326));
    CHECK(pqc_qube_decaps_checked(ss,16,NULL,3287,sk,3326));
    CHECK(pqc_qube_decaps_checked(ss,16,ct,3287,NULL,3326));
    CHECK(filled(pk,3294,0xa5)&&filled(sk,3326,0xa5)&&filled(ct,3287,0xa5)&&filled(ss,16,0xa5));
    const pqc_kem *a=pqc_ngcc_qube_algorithm();
    CHECK(a&&a->public_key_bytes==3294&&a->secret_key_bytes==3326&&a->ciphertext_bytes==3287&&a->shared_secret_bytes==16);
    CHECK(!a->keypair(pk,sk)); CHECK(!a->encaps(ct,ss,pk));
    CHECK(!a->decaps(got,ct,sk)); CHECK(!memcmp(ss,got,16));
    puts("QUBE-128-reference: API lengths, OS RNG, exact implicit rejection passed");
    return 0;
}
