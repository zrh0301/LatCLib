#include "internal.h"
#include "ngcc/drng.h"
#include "sym/keccak.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
static unsigned mode,step,calls;
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n){return mode==1&&++calls==step?NULL:__real_malloc(n);}
int __real_sha3_init(KECCAK1600_CTX*,unsigned char,size_t);
int __real_sha3_update(KECCAK1600_CTX*,const void*,size_t);
int __wrap_sha3_init(KECCAK1600_CTX *s,unsigned char p,size_t n){return mode==2&&++calls==step?0:__real_sha3_init(s,p,n);}
int __wrap_sha3_update(KECCAK1600_CTX *s,const void *p,size_t n){return mode==3&&++calls==step?0:__real_sha3_update(s,p,n);}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"GreatWall line%d mode%u step%u\n",__LINE__,mode,step);return 1;}}while(0)
typedef struct{DRNG_ctx state;unsigned calls,fail,constant;} random_state;
static int random_bytes(void *v,uint8_t *p,size_t n){random_state *r=v;if(++r->calls==r->fail)return -1;if(r->constant){memset(p,0,n);return 0;}return get_random_number(&r->state,p,n*8);}
static int filled(const void *p,size_t n,uint8_t v){const uint8_t *b=p;for(size_t i=0;i<n;++i)if(b[i]!=v)return 0;return 1;}
static uint8_t pk[50],sk[50],sig[8012],out[8012],message[128],p2[50],s2[50];
static size_t outlen;
static int operation(unsigned op){
    uint8_t seed[64]={23};random_state rng={0};
    /* Fixture setup is outside the operation whose failures are injected. */
    const unsigned saved_mode=mode;mode=0;
    const int initialized=init_random_number(&rng.state,seed,64);mode=saved_mode;
    if(initialized)return -1;
    if(op==0){memset(out,0xa5,sizeof out);outlen=99;return pqc_ngcc_greatwall_signature_rng(out,sizeof out,&outlen,message,sizeof message,sk,50,random_bytes,&rng);}
    if(op==1)return pqc_ngcc_greatwall_verify(sig,sizeof sig,message,sizeof message,pk,50);
    memset(p2,0xa5,50);memset(s2,0xa5,50);return pqc_ngcc_greatwall_keypair_rng(p2,50,s2,50,random_bytes,&rng);
}
int main(void){
    uint8_t seed[64]={23};random_state rng={0};
    for(unsigned i=0;i<128;++i)message[i]=(uint8_t)(i*37);
    CHECK(!init_random_number(&rng.state,seed,64));
    CHECK(!pqc_ngcc_greatwall_keypair_rng(pk,50,sk,50,random_bytes,&rng));
    CHECK(!operation(0));memcpy(sig,out,sizeof sig);CHECK(outlen==8012&&!operation(1));
    CHECK(!operation(0)&&!memcmp(out,sig,sizeof sig));
    seed[0]++;CHECK(!init_random_number(&rng.state,seed,64));rng.calls=0;
    CHECK(!pqc_ngcc_greatwall_keypair_rng(p2,50,s2,50,random_bytes,&rng));CHECK(memcmp(pk,p2,50)&&memcmp(sk,s2,50));
    const unsigned positions[]={0,127,511,1023,2047,4095,5095,6095,7095,7900,7967,7968,7990,7992,8007,8008,8011};
    for(unsigned i=0;i<sizeof(positions)/sizeof(*positions);++i){sig[positions[i]]^=1;CHECK(operation(1));sig[positions[i]]^=1;}
    for(unsigned bit=0;bit<8;++bit){sig[7991]^=(uint8_t)(1u<<bit);CHECK(operation(1));sig[7991]^=(uint8_t)(1u<<bit);}
    for(unsigned i=0;i<2;++i)for(unsigned bit=5;bit<8;++bit){
        const unsigned pos=i?49:24;pk[pos]^=(uint8_t)(1u<<bit);CHECK(operation(1));pk[pos]^=(uint8_t)(1u<<bit);
        sk[pos]^=(uint8_t)(1u<<bit);CHECK(operation(0)&&!outlen&&filled(out,sizeof out,0));sk[pos]^=(uint8_t)(1u<<bit);
    }
    message[0]^=1;CHECK(operation(1));message[0]^=1;pk[0]^=1;CHECK(operation(1));pk[0]^=1;
    unsigned faults=0;
    for(unsigned op=0;op<3;++op)for(mode=1;mode<=3;++mode){
        step=0;calls=0;CHECK(!operation(op));unsigned total=calls;
        if(!total)continue;
        if(mode==1)for(step=1;step<=total;++step){calls=0;CHECK(operation(op));if(op==0)CHECK(!outlen&&filled(out,sizeof out,0));if(op==2)CHECK(filled(p2,50,0)&&filled(s2,50,0));++faults;}
        else{unsigned points[3]={1,(total+1)/2,total};for(unsigned j=0;j<3;++j){step=points[j];calls=0;CHECK(operation(op));if(op==0)CHECK(!outlen&&filled(out,sizeof out,0));if(op==2)CHECK(filled(p2,50,0)&&filled(s2,50,0));++faults;}}
    }
    mode=step=0;rng.calls=0;rng.fail=1;
    CHECK(pqc_ngcc_greatwall_keypair_rng(p2,50,s2,50,random_bytes,&rng));CHECK(filled(p2,50,0)&&filled(s2,50,0));
    rng.calls=0;outlen=99;CHECK(pqc_ngcc_greatwall_signature_rng(out,8012,&outlen,message,128,sk,50,random_bytes,&rng));CHECK(!outlen&&filled(out,sizeof out,0));
    rng.fail=0;rng.calls=0;rng.constant=1;CHECK(pqc_ngcc_greatwall_keypair_rng(p2,50,s2,50,random_bytes,&rng));CHECK(rng.calls==1024&&filled(p2,50,0)&&filled(s2,50,0));
    memset(out,0xa5,sizeof out);outlen=77;
    CHECK(pqc_ngcc_greatwall_signature_rng(out,8011,&outlen,message,128,sk,50,NULL,NULL));
    CHECK(pqc_ngcc_greatwall_signature_rng(out,8012,&outlen,NULL,1,sk,50,NULL,NULL));
    CHECK(pqc_ngcc_greatwall_signature_rng(out,8012,&outlen,message,SIZE_MAX,sk,50,NULL,NULL));
    CHECK(pqc_ngcc_greatwall_signature_rng(out,8012,&outlen,message,128,sk,49,NULL,NULL));
    CHECK(outlen==77&&filled(out,sizeof out,0xa5));
    CHECK(pqc_ngcc_greatwall_verify(sig,8011,message,128,pk,50));CHECK(pqc_ngcc_greatwall_verify(sig,8012,NULL,1,pk,50));
    rng.constant=0;CHECK(!init_random_number(&rng.state,seed,64));
    CHECK(!pqc_ngcc_greatwall_signature_rng(out,8012,&outlen,NULL,0,sk,50,random_bytes,&rng));CHECK(!pqc_ngcc_greatwall_verify(out,outlen,NULL,0,pk,50));
    CHECK(!operation(0)&&!operation(1));
    printf("GreatWall192f: %u allocation/hash faults,25 signature mutations,12 key padding cases,RNG failure/bound,contracts passed\n",faults);return 0;
}
