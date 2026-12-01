#include "../../alg/ngcc_oaep/internal.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"OAEP fault line %d mode%u at%u\n",__LINE__,mode,fail_at);return 1;}}while(0)
static unsigned mode,calls,fail_at;
int __real_sm3hash(unsigned long long,const uint8_t *,unsigned long long,uint8_t *);
int __wrap_sm3hash(unsigned long long n,const uint8_t *i,unsigned long long z,uint8_t *o){if(mode==1&&++calls==fail_at)return -1;return __real_sm3hash(n,i,z,o);}
int __real_pseudoXOF(unsigned long long,const uint8_t *,unsigned long long,uint8_t *);
int __wrap_pseudoXOF(unsigned long long n,const uint8_t *i,unsigned long long z,uint8_t *o){if(mode==2&&++calls==fail_at)return -1;return __real_pseudoXOF(n,i,z,o);}
int __real_pqc_oaep_inverse(int16_t *,const int16_t *);
int __wrap_pqc_oaep_inverse(int16_t *o,const int16_t *i){if(mode==3&&++calls>=fail_at)return -1;return __real_pqc_oaep_inverse(o,i);}
typedef struct {DRNG_ctx rng;unsigned calls,fail;} random_state;
static unsigned random_calls;
static int random_bytes(void *ctx,uint8_t *out,size_t n){random_state *s=ctx;++random_calls;return ++s->calls==s->fail?-1:get_random_number(&s->rng,out,n*8);}
static uint8_t pk[1053],sk[2138],ct[1085],ss[32],opk[1053],osk[2138],oct[1085],oss[32];
static int zero(const uint8_t *p,size_t n){for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static int cleared(unsigned op){return op==0?zero(opk,1053)&&zero(osk,2138):op==1?zero(oct,1085)&&zero(oss,32):zero(oss,32);}
static int operation(unsigned op,unsigned fail)
{uint8_t seed[64]={89};random_state r;memset(&r,0,sizeof r);r.fail=fail;if(init_random_number(&r.rng,seed,64))return -9;memset(opk,0xa5,1053);memset(osk,0xa5,2138);memset(oct,0xa5,1085);memset(oss,0xa5,32);random_calls=0;
 if(op==0)return pqc_oaep_keypair_with_rng(opk,1053,osk,2138,random_bytes,&r);
 if(op==1)return pqc_oaep_encaps_with_rng(oct,1085,oss,32,pk,1053,random_bytes,&r);
 return pqc_oaep_decaps_checked(oss,32,ct,1085,sk,2138);}
int main(void)
{
    uint8_t seed[64]={89};random_state r;memset(&r,0,sizeof r);CHECK(!init_random_number(&r.rng,seed,64));CHECK(!pqc_oaep_keypair_with_rng(pk,1053,sk,2138,random_bytes,&r));CHECK(!pqc_oaep_encaps_with_rng(ct,1085,ss,32,pk,1053,random_bytes,&r));unsigned checked=0;
    for(unsigned op=0;op<3;++op)for(mode=1;mode<=2;++mode){fail_at=0;calls=0;CHECK(!operation(op,0));unsigned total=calls;for(fail_at=1;fail_at<=total;++fail_at){calls=0;CHECK(operation(op,0)==-1);CHECK(cleared(op));++checked;}}
    mode=3;for(fail_at=1;fail_at<=2;++fail_at){calls=0;CHECK(operation(0,0)==-1);CHECK(cleared(0));CHECK(random_calls==(fail_at==1?256U:257U));++checked;}
    mode=0;for(unsigned step=1;step<=2;++step){CHECK(operation(0,step)==-1);CHECK(cleared(0));++checked;}CHECK(operation(1,1)==-1);CHECK(cleared(1));++checked;
    CHECK(!operation(0,0));CHECK(!operation(1,0));CHECK(!operation(2,0));CHECK(!memcmp(oss,ss,32));
    printf("OAEP648-fixed:%u hash/RNG/inverse-exhaustion failure contracts with cleared outputs passed\n",checked);return 0;
}
