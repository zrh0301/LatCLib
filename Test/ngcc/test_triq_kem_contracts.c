#include "../../alg/ngcc_triq_kem/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
extern const pqc_kem *pqc_ngcc_triq_kem_algorithm(void);
#define CHECK(x) do {if(!(x)){fprintf(stderr,"TriQ KEM line %d\n",__LINE__);return 1;}}while(0)
static int fill(const uint8_t *p,size_t n,uint8_t x)
{for(size_t i=0;i<n;++i)if(p[i]!=x)return 0;return 1;}
static int rejection(uint8_t *key,const uint8_t *ct,const uint8_t *sk)
{
    uint8_t p[2055],j[4119],h[32];
    memcpy(p,sk,2054);p[2054]=1;if(sm3hash(256,p,sizeof(p)*8,h))return -1;
    memcpy(j,h,16);memcpy(j+16,sk+2070,16);memcpy(j+32,ct,4086);j[4118]=3;
    if(sm3hash(256,j,sizeof(j)*8,h))return -1;
    memcpy(key,h,16);return 0;
}
int main(void)
{
    const pqc_kem *a=pqc_ngcc_triq_kem_algorithm();
    uint8_t pk[2054],sk[2102],ct[4086],ss[16],check[16],bad[4086],expected[16];
    CHECK(a->public_key_bytes==2054&&a->secret_key_bytes==2102&&a->ciphertext_bytes==4086&&a->shared_secret_bytes==16);
    CHECK(!a->keypair(pk,sk)&&!a->encaps(ct,ss,pk)&&!a->decaps(check,ct,sk)&&!memcmp(ss,check,16));
    for(unsigned i=0;i<35;++i) {
        memcpy(bad,ct,4086);
        if(i<32)bad[(i*131)%4086]^=(uint8_t)(1u<<(i%8));
        else bad[2037]|=(uint8_t)(1u<<(i-27));
        CHECK(!a->decaps(check,bad,sk)&&memcmp(check,ss,16)&&!rejection(expected,bad,sk)&&!memcmp(check,expected,16));
    }
    for(int delta=-1;delta<=1;delta+=2) {
        memset(bad,0xa5,sizeof(bad));memset(check,0xa5,16);
        CHECK(pqc_triq_kem_encaps_with_rng(bad,4086+delta,check,16,pk,2054,NULL,NULL)!=0&&fill(bad,sizeof(bad),0xa5)&&fill(check,16,0xa5));
        CHECK(pqc_triq_kem_encaps_with_rng(bad,4086,check,16,pk,2054+delta,NULL,NULL)!=0&&fill(bad,sizeof(bad),0xa5));
        CHECK(pqc_triq_kem_decaps_checked(check,16,ct,4086+delta,sk,2102)!=0&&fill(check,16,0xa5));
        CHECK(pqc_triq_kem_decaps_checked(check,16,ct,4086,sk,2102+delta)!=0&&fill(check,16,0xa5));
    }
    CHECK(pqc_triq_kem_decaps_checked(NULL,16,ct,4086,sk,2102)!=0);
    CHECK(pqc_triq_kem_encaps_with_rng(bad,4086,check,16,NULL,2054,NULL,NULL)!=0);
    pk[2053]|=0x20;memset(bad,0xa5,4086);memset(check,0xa5,16);
    CHECK(a->encaps(bad,check,pk)!=0&&fill(bad,4086,0)&&fill(check,16,0));
    sk[2053]|=0x20;memset(check,0xa5,16);
    CHECK(a->decaps(check,ct,sk)!=0&&fill(check,16,0));
    puts("TriQ-KEM: public RNG roundtrip, 35 implicit-rejection oracles, lengths and canonical encodings passed");return 0;
}
