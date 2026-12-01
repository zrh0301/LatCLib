#include "../../alg/ngcc_viper/internal.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Viper failure line %d mode %u step %u\n",__LINE__,mode,fail_at);return 1;}}while(0)
static unsigned mode,fail_at,calls;
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{if(mode==1&&++calls==fail_at)return -1;return __real_pseudoXOF(bits,in,n,out);}
int __real_pqc_poly256_mul_negacyclic_pow2(uint16_t *,const uint16_t *,const uint16_t *,unsigned,uint16_t *,size_t);
int __wrap_pqc_poly256_mul_negacyclic_pow2(uint16_t *out,const uint16_t *a,const uint16_t *b,unsigned logq,uint16_t *workspace,size_t words)
{if(mode==2&&++calls==fail_at)return -1;return __real_pqc_poly256_mul_negacyclic_pow2(out,a,b,logq,workspace,words);}
typedef struct{DRNG_ctx state;unsigned calls,fail;} random_state;
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{random_state *s=ctx;return ++s->calls==s->fail?-1:get_random_number(&s->state,out,(unsigned long long)n*8);}
static uint8_t pk[608],sk[1424],ct[736],ss[16],out_pk[608],out_sk[1424],out_ct[736],out_ss[16];
static int zero(const uint8_t *p,size_t n)
{for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static int operation(unsigned op,unsigned random_fail)
{
    uint8_t seed[64]={71};random_state rng; rng.calls=0;rng.fail=random_fail;
    if(init_random_number(&rng.state,seed,64))return -9;
    memset(out_pk,0xa5,sizeof(out_pk));memset(out_sk,0xa5,sizeof(out_sk));memset(out_ct,0xa5,sizeof(out_ct));memset(out_ss,0xa5,sizeof(out_ss));
    if(op==0)return pqc_viper_keypair_with_rng(out_pk,608,out_sk,1424,random_bytes,&rng);
    if(op==1)return pqc_viper_encaps_with_rng(out_ct,736,out_ss,16,pk,608,random_bytes,&rng);
    return pqc_viper_decaps_checked(out_ss,16,ct,736,sk,1424);
}
static int cleared(unsigned op)
{return op==0?zero(out_pk,608)&&zero(out_sk,1424):op==1?zero(out_ct,736)&&zero(out_ss,16):zero(out_ss,16);}
int main(void)
{
    uint8_t seed[64]={71};random_state rng;rng.calls=0;rng.fail=0;
    CHECK(!init_random_number(&rng.state,seed,64));
    CHECK(!pqc_viper_keypair_with_rng(pk,608,sk,1424,random_bytes,&rng));CHECK(!pqc_viper_encaps_with_rng(ct,736,ss,16,pk,608,random_bytes,&rng));
    unsigned checked=0;
    for(unsigned op=0;op<3;++op)for(mode=1;mode<=2;++mode){
        fail_at=0;calls=0;CHECK(!operation(op,0));unsigned total=calls;
        for(fail_at=1;fail_at<=total;++fail_at){calls=0;CHECK(operation(op,0));CHECK(cleared(op));++checked;}
    }
    mode=0;fail_at=0;
    for(unsigned step=1;step<=3;++step){CHECK(operation(0,step));CHECK(cleared(0));++checked;}
    CHECK(operation(1,1));CHECK(cleared(1));++checked;
    CHECK(!operation(0,0));CHECK(!operation(1,0));CHECK(!operation(2,0));CHECK(!memcmp(out_ss,ss,16));
    printf("MAMBA-Viper-128: %u XOF/RNG/shared-product failure points clear outputs\n",checked);return 0;
}
