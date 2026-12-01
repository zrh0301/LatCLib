#include "../../alg/ngcc_ctl/internal.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"CTL failure line %d step %u\n",__LINE__,fail_at);return 1;}}while(0)
static unsigned fail_at,calls,force_reject,sample_calls;
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{ if(++calls==fail_at)return -1;return __real_pseudoXOF(bits,in,n,out); }
int __real_pqc_ctl_ref_keygen_make_fg(int8_t *,int8_t *,uint16_t *,uint32_t,unsigned,const void *,size_t,uint32_t *);
int __wrap_pqc_ctl_ref_keygen_make_fg(int8_t *f,int8_t *g,uint16_t *h,uint32_t q,unsigned logn,const void *seed,size_t n,uint32_t *tmp)
{ ++sample_calls;if(force_reject)return 0;return __real_pqc_ctl_ref_keygen_make_fg(f,g,h,q,logn,seed,n,tmp); }
typedef struct{DRNG_ctx state;unsigned fail;} random_state;
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{ random_state *s=ctx;return s->fail?-1:get_random_number(&s->state,out,(unsigned long long)n*8); }
static uint8_t pk[521],sk[2953],ct[473],ss[16],out_pk[521],out_sk[2953],out_ct[473],out_ss[16];
static int zero(const uint8_t *p,size_t n)
{ for(size_t i=0;i<n;++i)if(p[i])return 0;return 1; }
static int operation(unsigned op,unsigned random_fail)
{
    uint8_t seed[64]={71};random_state rng; rng.fail=random_fail;
    if(init_random_number(&rng.state,seed,64))return -9;
    memset(out_pk,0xa5,sizeof(out_pk));memset(out_sk,0xa5,sizeof(out_sk));memset(out_ct,0xa5,sizeof(out_ct));memset(out_ss,0xa5,sizeof(out_ss));
    if(op==0)return pqc_ctl_keypair_with_rng(out_pk,521,out_sk,2953,random_bytes,&rng);
    if(op==1)return pqc_ctl_encaps_with_rng(out_ct,473,out_ss,16,pk,521,random_bytes,&rng);
    return pqc_ctl_decaps_checked(out_ss,16,ct,473,sk,2953);
}
static int cleared(unsigned op)
{ return op==0?zero(out_pk,521)&&zero(out_sk,2953):op==1?zero(out_ct,473)&&zero(out_ss,16):zero(out_ss,16); }
int main(void)
{
    uint8_t seed[64]={71};random_state rng; rng.fail=0;
    CHECK(!init_random_number(&rng.state,seed,64));
    CHECK(!pqc_ctl_keypair_with_rng(pk,521,sk,2953,random_bytes,&rng));CHECK(!pqc_ctl_encaps_with_rng(ct,473,ss,16,pk,521,random_bytes,&rng));
    unsigned checked=0;
    for(unsigned op=0;op<3;++op){
        fail_at=0;calls=0;CHECK(!operation(op,0));unsigned total=calls;
        for(fail_at=1;fail_at<=total;++fail_at){calls=0;CHECK(operation(op,0));CHECK(cleared(op));++checked;}
    }
    fail_at=0;CHECK(operation(0,1));CHECK(cleared(0));CHECK(operation(1,1));CHECK(cleared(1));checked+=2;
    force_reject=1;sample_calls=0;CHECK(operation(0,0));CHECK(cleared(0));CHECK(sample_calls==4096);force_reject=0;
    CHECK(!operation(0,0));CHECK(!operation(1,0));CHECK(!operation(2,0));CHECK(!memcmp(out_ss,ss,16));
    printf("CTL-257-512: %u XOF/RNG failure points clear outputs; keygen rejection is bounded\n",checked);return 0;
}
