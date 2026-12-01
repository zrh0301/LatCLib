#include "../../alg/ngcc_qube/internal.h"
#include "ngcc/drng.h"
#include "ngcc/xof.h"
#include "sym/sm3.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"QUBE failure line %d mode %u step %u\n",__LINE__,mode,fail_at);return 1;}}while(0)
static unsigned mode,fail_at,calls;
int __real_sm3_init(sm3_ctx *);
int __wrap_sm3_init(sm3_ctx *s){if(mode==11&&++calls==fail_at)return 0;return __real_sm3_init(s);}
int __real_sm3_update(sm3_ctx *,const void *,size_t);
int __wrap_sm3_update(sm3_ctx *s,const void *p,size_t n){if(mode==12&&++calls==fail_at)return 0;return __real_sm3_update(s,p,n);}
int __real_sm3_final(uint8_t *,sm3_ctx *);
int __wrap_sm3_final(uint8_t *o,sm3_ctx *s){if(mode==13&&++calls==fail_at)return 0;return __real_sm3_final(o,s);}
int __real_pqc_qube_hash(uint8_t *o,size_t z,uint8_t tag,const uint8_t *a,size_t an,const uint8_t *b,size_t bn,const uint8_t *c,size_t cn);
int __wrap_pqc_qube_hash(uint8_t *o,size_t z,uint8_t tag,const uint8_t *a,size_t an,const uint8_t *b,size_t bn,const uint8_t *c,size_t cn)
{if(mode==1&&++calls==fail_at)return -1;return __real_pqc_qube_hash(o,z,tag,a,an,b,bn,c,cn);}
int __real_pqc_ngcc_xof_init(pqc_ngcc_xof *s,const uint8_t *in,size_t n);
int __wrap_pqc_ngcc_xof_init(pqc_ngcc_xof *s,const uint8_t *in,size_t n)
{if(mode==2&&++calls==fail_at)return -1;return __real_pqc_ngcc_xof_init(s,in,n);}
int __real_pqc_ngcc_xof_bytes(pqc_ngcc_xof *s,uint8_t *out,size_t n);
int __wrap_pqc_ngcc_xof_bytes(pqc_ngcc_xof *s,uint8_t *out,size_t n)
{if(mode==3&&++calls==fail_at)return -1;return __real_pqc_ngcc_xof_bytes(s,out,n);}
int __real_pqc_ngcc_xof_range(uint8_t *o,size_t z,const uint8_t *i,size_t n,uint64_t start);
int __wrap_pqc_ngcc_xof_range(uint8_t *o,size_t z,const uint8_t *i,size_t n,uint64_t start)
{if(mode==10){memset(o,0xff,z);return 0;}if(mode==4&&++calls==fail_at)return -1;return __real_pqc_ngcc_xof_range(o,z,i,n,start);}
int __real_pqc_gf2x_mul_cyclic(uint64_t *out,const uint64_t *a,const uint64_t *b,size_t n,uint64_t *work,size_t words);
int __wrap_pqc_gf2x_mul_cyclic(uint64_t *out,const uint64_t *a,const uint64_t *b,size_t n,uint64_t *work,size_t words)
{if(mode==5&&++calls==fail_at)return -1;return __real_pqc_gf2x_mul_cyclic(out,a,b,n,work,words);}
int __real_pqc_reed_muller_encode(uint64_t *o,const uint8_t *i,size_t n,unsigned r);
int __wrap_pqc_reed_muller_encode(uint64_t *o,const uint8_t *i,size_t n,unsigned r)
{if(mode==6&&++calls==fail_at)return -1;return __real_pqc_reed_muller_encode(o,i,n,r);}
int __real_pqc_reed_muller_decode(uint8_t *o,const uint64_t *i,size_t n,unsigned r);
int __wrap_pqc_reed_muller_decode(uint8_t *o,const uint64_t *i,size_t n,unsigned r)
{if(mode==7&&++calls==fail_at)return -1;return __real_pqc_reed_muller_decode(o,i,n,r);}
int __real_pqc_gf256_11d_fft16(uint16_t *o,const uint16_t *i,size_t n);
int __wrap_pqc_gf256_11d_fft16(uint16_t *o,const uint16_t *i,size_t n)
{if(mode==8&&++calls==fail_at)return -1;return __real_pqc_gf256_11d_fft16(o,i,n);}
int __real_pqc_gf256_11d_fft16_roots_xor(uint8_t *o,const uint16_t *i);
int __wrap_pqc_gf256_11d_fft16_roots_xor(uint8_t *o,const uint16_t *i)
{if(mode==9&&++calls==fail_at)return -1;return __real_pqc_gf256_11d_fft16_roots_xor(o,i);}
typedef struct{DRNG_ctx state;unsigned calls,fail;} random_state;
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{random_state *s=ctx;return ++s->calls==s->fail?-1:get_random_number(&s->state,out,(unsigned long long)n*8);}
static uint8_t pk[3294],sk[3326],ct[3287],ss[16],out_pk[3294],out_sk[3326],out_ct[3287],out_ss[16];
static int zero(const uint8_t *p,size_t n)
{for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static int operation(unsigned op,unsigned random_fail)
{
    uint8_t seed[64]={71};random_state rng; rng.calls=0;rng.fail=random_fail;
    if(init_random_number(&rng.state,seed,64))return -9;
    memset(out_pk,0xa5,sizeof(out_pk));memset(out_sk,0xa5,sizeof(out_sk));memset(out_ct,0xa5,sizeof(out_ct));memset(out_ss,0xa5,sizeof(out_ss));
    if(op==0)return pqc_qube_keypair_with_rng(out_pk,3294,out_sk,3326,random_bytes,&rng);
    if(op==1)return pqc_qube_encaps_with_rng(out_ct,3287,out_ss,16,pk,3294,random_bytes,&rng);
    return pqc_qube_decaps_checked(out_ss,16,ct,3287,sk,3326);
}
static int cleared(unsigned op)
{return op==0?zero(out_pk,3294)&&zero(out_sk,3326):op==1?zero(out_ct,3287)&&zero(out_ss,16):zero(out_ss,16);}
int main(void)
{
    uint8_t seed[64]={71};random_state rng;rng.calls=0;rng.fail=0;
    CHECK(!init_random_number(&rng.state,seed,64));
    CHECK(!pqc_qube_keypair_with_rng(pk,3294,sk,3326,random_bytes,&rng));CHECK(!pqc_qube_encaps_with_rng(ct,3287,ss,16,pk,3294,random_bytes,&rng));
    unsigned checked=0;
    for(unsigned op=0;op<3;++op)for(mode=1;mode<=9;++mode){
        fail_at=0;calls=0;CHECK(!operation(op,0));unsigned total=calls;
        for(fail_at=1;fail_at<=total;++fail_at){calls=0;CHECK(operation(op,0));CHECK(cleared(op));++checked;}
    }
    mode=10;for(unsigned op=0;op<3;++op){CHECK(operation(op,0));CHECK(cleared(op));++checked;}
    pqc_qube_stream stream,before;uint64_t sampled[205];pqc_qube_stream_init(&stream,seed);before=stream;memset(sampled,0xa5,sizeof sampled);
    CHECK(pqc_qube_sample(&stream,sampled,76));CHECK(!memcmp(&stream,&before,sizeof stream));
    for(unsigned i=0;i<205;++i)CHECK(sampled[i]==UINT64_C(0xa5a5a5a5a5a5a5a5));
    ++checked;
    for(mode=11;mode<=13;++mode){unsigned total=mode==12?4:1;
        for(fail_at=1;fail_at<=total;++fail_at){calls=0;memset(out_ss,0xa5,16);CHECK(pqc_qube_hash(out_ss,16,3,seed,16,seed,16,seed,16));for(unsigned i=0;i<16;++i)CHECK(out_ss[i]==0xa5);++checked;}}
    mode=0;fail_at=0;
    for(unsigned step=1;step<=2;++step){CHECK(operation(0,step));CHECK(cleared(0));++checked;}
    for(unsigned step=1;step<=2;++step){CHECK(operation(1,step));CHECK(cleared(1));++checked;}
    CHECK(!operation(0,0));CHECK(!operation(1,0));CHECK(!operation(2,0));CHECK(!memcmp(out_ss,ss,16));
    printf("QUBE-128-reference: %u hash/XOF/RNG/coding/product/exhaustion failure contracts passed\n",checked);return 0;
}
