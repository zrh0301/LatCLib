#include "internal.h"
#include "ngcc/drng.h"
#include "sym/sm3.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
static unsigned mode,step,calls;
void *__real_malloc(size_t);void *__real_calloc(size_t,size_t);
void *__wrap_malloc(size_t n){return mode==1&&++calls==step?NULL:__real_malloc(n);}
void *__wrap_calloc(size_t n,size_t z){return mode==2&&++calls==step?NULL:__real_calloc(n,z);}
int __real_sm3_init(sm3_ctx*);int __real_sm3_update(sm3_ctx*,const void*,size_t);int __real_sm3_final(uint8_t*,sm3_ctx*);
int __wrap_sm3_init(sm3_ctx *s){return mode==3&&++calls==step?0:__real_sm3_init(s);}
int __wrap_sm3_update(sm3_ctx *s,const void *p,size_t n){return mode==4&&++calls==step?0:__real_sm3_update(s,p,n);}
int __wrap_sm3_final(uint8_t *o,sm3_ctx *s){return mode==5&&++calls==step?0:__real_sm3_final(o,s);}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Galas line%d mode%u step%u\n",__LINE__,mode,step);return 1;}}while(0)
typedef struct{DRNG_ctx state;unsigned calls,fail,constant;} random_state;
static int random_bytes(void *v,uint8_t *p,size_t n){random_state *r=v;if(++r->calls==r->fail)return -1;if(r->constant){memset(p,0,n);return 0;}return get_random_number(&r->state,p,n*8);}
static int filled(const void *p,size_t n,uint8_t v){const uint8_t *b=p;for(size_t i=0;i<n;++i)if(b[i]!=v)return 0;return 1;}
static uint8_t pk[40],sk[40],sig[5964],out[5964],message[128];
static size_t outlen;
static int operation(unsigned op) {
    if(op==0){memset(out,0xa5,sizeof out);outlen=99;return pqc_ngcc_galas_signature(out,sizeof out,&outlen,message,sizeof message,sk,40);}
    return pqc_ngcc_galas_verify(sig,sizeof sig,message,sizeof message,pk,40);
}
int main(void) {
    uint8_t seed[64]={23},p2[40],s2[40];random_state rng={0};
    for(unsigned i=0;i<128;++i)message[i]=(uint8_t)(i*37);
    CHECK(!init_random_number(&rng.state,seed,64));
    CHECK(!pqc_ngcc_galas_keypair_rng(pk,40,sk,40,random_bytes,&rng));
    CHECK(!operation(0));memcpy(sig,out,sizeof sig);CHECK(outlen==5964&&!operation(1));
    CHECK(!operation(0)&&!memcmp(out,sig,sizeof sig));
    seed[0]++;CHECK(!init_random_number(&rng.state,seed,64));rng.calls=0;
    CHECK(!pqc_ngcc_galas_keypair_rng(p2,40,s2,40,random_bytes,&rng));CHECK(memcmp(pk,p2,40)&&memcmp(sk,s2,40));
    const unsigned positions[]={0,112,2127,2128,2149,2150,2199,2200,2239,2240,3039,3040,5919,5920,5939,5940,5959,5960,5963};
    for(unsigned i=0;i<sizeof(positions)/sizeof(*positions);++i){sig[positions[i]]^=1;CHECK(operation(1));sig[positions[i]]^=1;}
    message[0]^=1;CHECK(operation(1));message[0]^=1;pk[0]^=1;CHECK(operation(1));pk[0]^=1;
    sk[20]^=1;CHECK(operation(0)&&outlen==0&&filled(out,sizeof out,0));sk[20]^=1;
    unsigned faults=0;
    for(unsigned op=0;op<2;++op)for(mode=1;mode<=5;++mode){
        step=0;calls=0;CHECK(!operation(op));unsigned total=calls;
        if(mode<=2)for(step=1;step<=total;++step){calls=0;CHECK(operation(op));if(!op)CHECK(!outlen&&filled(out,sizeof out,0));++faults;}
        else {unsigned points[3]={1,total/2,total};for(unsigned i=0;i<3;++i){step=points[i];calls=0;CHECK(operation(op));if(!op)CHECK(!outlen&&filled(out,sizeof out,0));++faults;}}
    }
    mode=step=0;
    for(unsigned fail=1;fail<=2;++fail){rng.calls=0;rng.fail=fail;memset(p2,0xa5,40);memset(s2,0xa5,40);CHECK(pqc_ngcc_galas_keypair_rng(p2,40,s2,40,random_bytes,&rng));CHECK(filled(p2,40,0)&&filled(s2,40,0));}
    rng.fail=0;rng.calls=0;rng.constant=1;CHECK(pqc_ngcc_galas_keypair_rng(p2,40,s2,40,random_bytes,&rng));CHECK(rng.calls==2048&&filled(p2,40,0)&&filled(s2,40,0));
    memset(out,0xa5,sizeof out);outlen=77;
    CHECK(pqc_ngcc_galas_signature(out,5963,&outlen,message,128,sk,40));
    CHECK(pqc_ngcc_galas_signature(out,5964,&outlen,NULL,1,sk,40));
    CHECK(pqc_ngcc_galas_signature(out,5964,&outlen,message,SIZE_MAX,sk,40));
    CHECK(pqc_ngcc_galas_signature(out,5964,&outlen,message,128,sk,39));
    CHECK(pqc_ngcc_galas_signature(NULL,5964,&outlen,message,128,sk,40));
    CHECK(outlen==77&&filled(out,sizeof out,0xa5));
    CHECK(pqc_ngcc_galas_verify(sig,5963,message,128,pk,40));CHECK(pqc_ngcc_galas_verify(sig,5964,NULL,1,pk,40));
    CHECK(!pqc_ngcc_galas_signature(out,sizeof out,&outlen,NULL,0,sk,40));CHECK(!pqc_ngcc_galas_verify(out,outlen,NULL,0,pk,40));
    CHECK(!operation(0)&&!operation(1));
    printf("Galas160F: %u allocation/hash fault positions,19 signature regions, RNG failures/bound, deterministic sign and contracts passed\n",faults);return 0;
}
