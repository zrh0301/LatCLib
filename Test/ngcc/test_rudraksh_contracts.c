#include "../../alg/ngcc_rudraksh/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
static uint32_t state=7;
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{(void)ctx;for(size_t i=0;i<n;++i){state=1664525u*state+1013904223u;out[i]=(uint8_t)(state>>24);}return 0;}
static int filled(const uint8_t *p,size_t n,uint8_t v){for(size_t i=0;i<n;++i)if(p[i]!=v)return 0;return 1;}
#define CHECK(c) do{if(!(c)){fprintf(stderr,"Rudraksh contract line %d\n",__LINE__);return 1;}}while(0)
int main(void)
{
    uint8_t pk[880],sk[1776],ct[912],ss[16],got[16],a[1776],b[1776],in[928],fallback[16];
    CHECK(!pqc_rudraksh_keypair_with_rng(pk,880,sk,1776,random_bytes,NULL));
    CHECK(!pqc_rudraksh_encaps_with_rng(ct,912,ss,16,pk,880,random_bytes,NULL));
    CHECK(!pqc_rudraksh_decaps_checked(got,16,ct,912,sk,1776)&&!memcmp(got,ss,16));
    const size_t sizes[]={0,1,15,16,879,880,881,911,912,913,1775,1776,1777,SIZE_MAX};
    unsigned checked=0;
    for(unsigned i=0;i<sizeof(sizes)/sizeof(*sizes);++i) {
        size_t n=sizes[i];memset(a,0xa5,sizeof(a));memset(b,0xa5,sizeof(b));
        if(n!=880) {CHECK(pqc_rudraksh_keypair_with_rng(a,n,b,1776,random_bytes,NULL)==-1);CHECK(pqc_rudraksh_encaps_with_rng(a,912,b,16,pk,n,random_bytes,NULL)==-1);checked+=2;}
        if(n!=1776) {CHECK(pqc_rudraksh_keypair_with_rng(a,880,b,n,random_bytes,NULL)==-1);CHECK(pqc_rudraksh_decaps_checked(a,16,ct,912,sk,n)==-1);checked+=2;}
        if(n!=912) {CHECK(pqc_rudraksh_encaps_with_rng(a,n,b,16,pk,880,random_bytes,NULL)==-1);CHECK(pqc_rudraksh_decaps_checked(a,16,ct,n,sk,1776)==-1);checked+=2;}
        if(n!=16) {CHECK(pqc_rudraksh_encaps_with_rng(a,912,b,n,pk,880,random_bytes,NULL)==-1);CHECK(pqc_rudraksh_decaps_checked(a,n,ct,912,sk,1776)==-1);checked+=2;}
        CHECK(filled(a,sizeof(a),0xa5)&&filled(b,sizeof(b),0xa5));
    }
    CHECK(pqc_rudraksh_keypair_with_rng(NULL,880,b,1776,random_bytes,NULL)==-1);
    CHECK(pqc_rudraksh_keypair_with_rng(a,880,NULL,1776,random_bytes,NULL)==-1);
    CHECK(pqc_rudraksh_encaps_with_rng(a,912,b,16,NULL,880,random_bytes,NULL)==-1);
    CHECK(pqc_rudraksh_encaps_with_rng(NULL,912,b,16,pk,880,random_bytes,NULL)==-1);
    CHECK(pqc_rudraksh_encaps_with_rng(a,912,NULL,16,pk,880,random_bytes,NULL)==-1);
    CHECK(pqc_rudraksh_decaps_checked(NULL,16,ct,912,sk,1776)==-1);
    CHECK(pqc_rudraksh_decaps_checked(a,16,NULL,912,sk,1776)==-1);
    CHECK(pqc_rudraksh_decaps_checked(a,16,ct,912,NULL,1776)==-1);
    CHECK(filled(a,sizeof(a),0xa5)&&filled(b,sizeof(b),0xa5));checked+=8;
    /* One modification in every polynomial and the compressed tail. The
     * exact implicit-rejection key is independently computed from ct || z. */
    for(unsigned i=0;i<10;++i) {
        memcpy(in,ct,912);in[i*96]^=1;memcpy(in+912,sk+1760,16);
        CHECK(!pseudoXOF(128,in,sizeof(in)*8,fallback));
        CHECK(!pqc_rudraksh_decaps_checked(got,16,in,912,sk,1776)&&!memcmp(got,fallback,16));
    }
    printf("Rudraksh: %u rejected argument cases and 10 exact fallback cases passed\n",checked);return 0;
}
