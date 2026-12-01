#include "../../alg/ngcc_ctl/internal.h"
#include "ngcc/drng.h"
#include "../../alg/ngcc_ctl/reference/ctl.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"CTL contract line %d\n",__LINE__); return 1; } } while (0)
static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int filled(const uint8_t *p, size_t n, uint8_t value)
{ for (size_t i=0;i<n;++i) if (p[i]!=value) return 0; return 1; }
int main(void)
{
    uint8_t pk[521],sk[2953],ct[473],ss[16],got[16],again[16],fallback[568],expected[16];
    uint8_t seed[64]={1}; DRNG_ctx rng;
    CHECK(!init_random_number(&rng,seed,sizeof(seed)));
    CHECK(!pqc_ctl_keypair_with_rng(pk,521,sk,2953,random_bytes,&rng));
    CHECK(!pqc_ctl_encaps_with_rng(ct,473,ss,16,pk,521,random_bytes,&rng));
    CHECK(!pqc_ctl_decaps_checked(got,16,ct,473,sk,2953)); CHECK(!memcmp(got,ss,16));
    ct[472]^=1;
    CHECK(!pqc_ctl_decaps_checked(got,16,ct,473,sk,2953));
    CHECK(!pqc_ctl_decaps_checked(again,16,ct,473,sk,2953));
    CHECK(!memcmp(got,again,16)); CHECK(memcmp(got,ss,16));
    pqc_ctl_ref_257_512_ciphertext decoded;
    CHECK(pqc_ctl_ref_257_512_decode_ciphertext(&decoded,ct,473)==473);
    memset(fallback,0,8);fallback[0]=1;fallback[1]=1;fallback[2]=9;fallback[3]=0x62;
    memcpy(fallback+8,sk+33,32);memcpy(fallback+40,decoded.c,512);memcpy(fallback+552,decoded.c2,16);
    uint8_t alternative[16],derive[32]={1,1,9,0x66};
    CHECK(!pseudoXOF(128,fallback,568*8,alternative));memcpy(derive+16,alternative,16);
    CHECK(!pseudoXOF(128,derive,32*8,expected));CHECK(!memcmp(got,expected,16));
    ct[0]^=1;memset(got,0xa5,16);CHECK(pqc_ctl_decaps_checked(got,16,ct,473,sk,2953));CHECK(filled(got,16,0));ct[0]^=1;
    sk[0]^=0x40;memset(got,0xa5,16);CHECK(pqc_ctl_decaps_checked(got,16,ct,473,sk,2953));CHECK(filled(got,16,0));sk[0]^=0x40;
    /* Length rejection must precede any buffer use and leave outputs untouched. */
    memset(pk,0xa5,sizeof(pk)); memset(sk,0xa5,sizeof(sk));
    memset(ct,0xa5,sizeof(ct)); memset(ss,0xa5,sizeof(ss));
    CHECK(pqc_ctl_keypair_with_rng(pk,520,sk,2953,random_bytes,&rng));
    CHECK(pqc_ctl_keypair_with_rng(pk,521,sk,2952,random_bytes,&rng));
    CHECK(pqc_ctl_keypair_with_rng(NULL,521,sk,2953,random_bytes,&rng));
    CHECK(pqc_ctl_keypair_with_rng(pk,521,NULL,2953,random_bytes,&rng));
    CHECK(pqc_ctl_encaps_with_rng(ct,472,ss,16,pk,521,random_bytes,&rng));
    CHECK(pqc_ctl_encaps_with_rng(ct,473,ss,15,pk,521,random_bytes,&rng));
    CHECK(pqc_ctl_encaps_with_rng(ct,473,ss,16,pk,520,random_bytes,&rng));
    CHECK(pqc_ctl_encaps_with_rng(ct,473,ss,16,NULL,521,random_bytes,&rng));
    CHECK(pqc_ctl_encaps_with_rng(NULL,473,ss,16,pk,521,random_bytes,&rng));
    CHECK(pqc_ctl_encaps_with_rng(ct,473,NULL,16,pk,521,random_bytes,&rng));
    CHECK(pqc_ctl_decaps_checked(ss,15,ct,473,sk,2953));
    CHECK(pqc_ctl_decaps_checked(ss,16,ct,472,sk,2953));
    CHECK(pqc_ctl_decaps_checked(ss,16,ct,473,sk,2952));
    CHECK(pqc_ctl_decaps_checked(NULL,16,ct,473,sk,2953));
    CHECK(pqc_ctl_decaps_checked(ss,16,NULL,473,sk,2953));
    CHECK(pqc_ctl_decaps_checked(ss,16,ct,473,NULL,2953));
    CHECK(filled(pk,521,0xa5)&&filled(sk,2953,0xa5)&&filled(ct,473,0xa5)&&filled(ss,16,0xa5));
    const pqc_kem *a=pqc_ngcc_ctl_algorithm();
    CHECK(a&&a->public_key_bytes==521&&a->secret_key_bytes==2953&&a->ciphertext_bytes==473&&a->shared_secret_bytes==16);
    CHECK(!a->keypair(pk,sk)); CHECK(!a->encaps(ct,ss,pk));
    CHECK(!a->decaps(got,ct,sk)); CHECK(!memcmp(ss,got,16));
    puts("CTL-257-512: API lengths, OS RNG, exact implicit rejection passed");
    return 0;
}
