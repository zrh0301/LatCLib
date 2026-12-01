#include "../../alg/ngcc_lore/internal.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"Lore contract line %d\n",__LINE__); return 1; } } while (0)
static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int filled(const uint8_t *p, size_t n, uint8_t value)
{ for (size_t i=0;i<n;++i) if (p[i]!=value) return 0; return 1; }
int main(void)
{
    uint8_t pk[610],sk[2108],ct[706],ss[32],got[32],again[32],fallback[64],expected[32];
    uint8_t seed[64]={1}; DRNG_ctx rng;
    CHECK(!init_random_number(&rng,seed,sizeof(seed)));
    CHECK(!pqc_lore_keypair_with_rng(pk,610,sk,2108,random_bytes,&rng));
    CHECK(!pqc_lore_encaps_with_rng(ct,706,ss,32,pk,610,random_bytes,&rng));
    CHECK(!pqc_lore_decaps_checked(got,32,ct,706,sk,2108)); CHECK(!memcmp(got,ss,32));
    ct[0]^=1;
    CHECK(!pqc_lore_decaps_checked(got,32,ct,706,sk,2108));
    CHECK(!pqc_lore_decaps_checked(again,32,ct,706,sk,2108));
    CHECK(!memcmp(got,again,32)); CHECK(memcmp(got,ss,32));
    memcpy(fallback,sk+2076,32); CHECK(!sm3hash(256,ct,706*8,fallback+32));
    CHECK(!pseudoXOF(256,fallback,64*8,expected)); CHECK(!memcmp(got,expected,32));
    /* Length rejection must precede any buffer use and leave outputs untouched. */
    memset(pk,0xa5,sizeof(pk)); memset(sk,0xa5,sizeof(sk));
    memset(ct,0xa5,sizeof(ct)); memset(ss,0xa5,sizeof(ss));
    CHECK(pqc_lore_keypair_with_rng(pk,609,sk,2108,random_bytes,&rng));
    CHECK(pqc_lore_keypair_with_rng(pk,610,sk,2107,random_bytes,&rng));
    CHECK(pqc_lore_keypair_with_rng(NULL,610,sk,2108,random_bytes,&rng));
    CHECK(pqc_lore_keypair_with_rng(pk,610,NULL,2108,random_bytes,&rng));
    CHECK(pqc_lore_encaps_with_rng(ct,705,ss,32,pk,610,random_bytes,&rng));
    CHECK(pqc_lore_encaps_with_rng(ct,706,ss,31,pk,610,random_bytes,&rng));
    CHECK(pqc_lore_encaps_with_rng(ct,706,ss,32,pk,609,random_bytes,&rng));
    CHECK(pqc_lore_encaps_with_rng(ct,706,ss,32,NULL,610,random_bytes,&rng));
    CHECK(pqc_lore_encaps_with_rng(NULL,706,ss,32,pk,610,random_bytes,&rng));
    CHECK(pqc_lore_encaps_with_rng(ct,706,NULL,32,pk,610,random_bytes,&rng));
    CHECK(pqc_lore_decaps_checked(ss,31,ct,706,sk,2108));
    CHECK(pqc_lore_decaps_checked(ss,32,ct,705,sk,2108));
    CHECK(pqc_lore_decaps_checked(ss,32,ct,706,sk,2107));
    CHECK(pqc_lore_decaps_checked(NULL,32,ct,706,sk,2108));
    CHECK(pqc_lore_decaps_checked(ss,32,NULL,706,sk,2108));
    CHECK(pqc_lore_decaps_checked(ss,32,ct,706,NULL,2108));
    CHECK(filled(pk,610,0xa5)&&filled(sk,2108,0xa5)&&filled(ct,706,0xa5)&&filled(ss,32,0xa5));
    /* Serialized sparse metadata must be validated before indexed reads. */
    CHECK(!pqc_lore_keypair_with_rng(pk,610,sk,2108,random_bytes,&rng));
    CHECK(!pqc_lore_encaps_with_rng(ct,706,ss,32,pk,610,random_bytes,&rng));
    uint8_t saved0=sk[0],saved1=sk[1];sk[0]=255;sk[1]=255;
    CHECK(pqc_lore_decaps_checked(got,32,ct,706,sk,2108));CHECK(filled(got,32,0));
    sk[0]=saved0;sk[1]=saved1;sk[2]=255;sk[3]=255;
    CHECK(pqc_lore_decaps_checked(got,32,ct,706,sk,2108));CHECK(filled(got,32,0));
    const pqc_kem *a=pqc_ngcc_lore_algorithm();
    CHECK(a&&a->public_key_bytes==610&&a->secret_key_bytes==2108&&a->ciphertext_bytes==706&&a->shared_secret_bytes==32);
    CHECK(!a->keypair(pk,sk)); CHECK(!a->encaps(ct,ss,pk));
    CHECK(!a->decaps(got,ct,sk)); CHECK(!memcmp(ss,got,32));
    puts("Lore-L1-SM3: API lengths, OS RNG, malformed keys and implicit rejection passed");
    return 0;
}
