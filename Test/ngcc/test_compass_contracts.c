#include "../../alg/ngcc_compass/internal.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"COMPASS contract line %d\n",__LINE__); return 1; } } while (0)
static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int filled(const uint8_t *p, size_t n, uint8_t value)
{ for (size_t i=0;i<n;++i) if (p[i]!=value) return 0; return 1; }
int main(void)
{
    uint8_t pk[672],sk[1504],ct[768],ss[32],got[32],again[32],fallback[800],expected[32];
    uint8_t seed[64]={1}; DRNG_ctx rng;
    CHECK(!init_random_number(&rng,seed,sizeof(seed)));
    CHECK(!pqc_compass_keypair_with_rng(pk,672,sk,1504,random_bytes,&rng));
    CHECK(!pqc_compass_encaps_with_rng(ct,768,ss,32,pk,672,random_bytes,&rng));
    CHECK(!pqc_compass_decaps_checked(got,32,ct,768,sk,1504)); CHECK(!memcmp(got,ss,32));
    ct[0]^=1;
    CHECK(!pqc_compass_decaps_checked(got,32,ct,768,sk,1504));
    CHECK(!pqc_compass_decaps_checked(again,32,ct,768,sk,1504));
    CHECK(!memcmp(got,again,32)); CHECK(memcmp(got,ss,32));
    memcpy(fallback,sk+1472,32); memcpy(fallback+32,ct,768);
    CHECK(!pseudoXOF(256,fallback,800*8,expected)); CHECK(!memcmp(got,expected,32));
    /* Length rejection must precede any buffer use and leave outputs untouched. */
    memset(pk,0xa5,sizeof(pk)); memset(sk,0xa5,sizeof(sk));
    memset(ct,0xa5,sizeof(ct)); memset(ss,0xa5,sizeof(ss));
    CHECK(pqc_compass_keypair_with_rng(pk,671,sk,1504,random_bytes,&rng));
    CHECK(pqc_compass_keypair_with_rng(pk,672,sk,1503,random_bytes,&rng));
    CHECK(pqc_compass_keypair_with_rng(NULL,672,sk,1504,random_bytes,&rng));
    CHECK(pqc_compass_keypair_with_rng(pk,672,NULL,1504,random_bytes,&rng));
    CHECK(pqc_compass_encaps_with_rng(ct,767,ss,32,pk,672,random_bytes,&rng));
    CHECK(pqc_compass_encaps_with_rng(ct,768,ss,31,pk,672,random_bytes,&rng));
    CHECK(pqc_compass_encaps_with_rng(ct,768,ss,32,pk,671,random_bytes,&rng));
    CHECK(pqc_compass_encaps_with_rng(ct,768,ss,32,NULL,672,random_bytes,&rng));
    CHECK(pqc_compass_encaps_with_rng(NULL,768,ss,32,pk,672,random_bytes,&rng));
    CHECK(pqc_compass_encaps_with_rng(ct,768,NULL,32,pk,672,random_bytes,&rng));
    CHECK(pqc_compass_decaps_checked(ss,31,ct,768,sk,1504));
    CHECK(pqc_compass_decaps_checked(ss,32,ct,767,sk,1504));
    CHECK(pqc_compass_decaps_checked(ss,32,ct,768,sk,1503));
    CHECK(pqc_compass_decaps_checked(NULL,32,ct,768,sk,1504));
    CHECK(pqc_compass_decaps_checked(ss,32,NULL,768,sk,1504));
    CHECK(pqc_compass_decaps_checked(ss,32,ct,768,NULL,1504));
    CHECK(filled(pk,672,0xa5)&&filled(sk,1504,0xa5)&&filled(ct,768,0xa5)&&filled(ss,32,0xa5));
    const pqc_kem *a=pqc_ngcc_compass_algorithm();
    CHECK(a&&a->public_key_bytes==672&&a->secret_key_bytes==1504&&a->ciphertext_bytes==768&&a->shared_secret_bytes==32);
    CHECK(!a->keypair(pk,sk)); CHECK(!a->encaps(ct,ss,pk));
    CHECK(!a->decaps(got,ct,sk)); CHECK(!memcmp(ss,got,32));
    puts("COMPASS-KEM-128: API lengths, OS RNG, exact implicit rejection passed");
    return 0;
}
