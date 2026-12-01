#include "../../alg/ngcc_nev_ake/internal.h"
#include "../../alg/ngcc_nev_ake/reference/math.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned xof_calls,xof_fail,rng_calls,rng_fail,inverse_calls,inverse_fail,judge_calls,judge_fail;
static unsigned seed;
static int fail_os,fail_init,fail_generate;
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long n,const unsigned char *m,unsigned long long l,unsigned char *o)
{ if (++xof_calls==xof_fail) return -1;return __real_pseudoXOF(n,m,l,o); }
int __real_pqc_q1409_mont2_inverse(poly *,const poly *);
int __wrap_pqc_q1409_mont2_inverse(poly *r,const poly *a)
{ ++inverse_calls;return inverse_fail?0:__real_pqc_q1409_mont2_inverse(r,a); }
int __real_pqc_q1409_mont2_inverse_judge(const poly *);
int __wrap_pqc_q1409_mont2_inverse_judge(const poly *a)
{ ++judge_calls;return judge_fail?0:__real_pqc_q1409_mont2_inverse_judge(a); }
int __real_pqc_randombytes(uint8_t *,size_t,pqc_rng_func,void *);
int __wrap_pqc_randombytes(uint8_t *o,size_t n,pqc_rng_func f,void *c)
{ if(fail_os && !f){if(n)o[0]=0x44;return -1;}return __real_pqc_randombytes(o,n,f,c); }
int __real_init_random_number(DRNG_ctx *,const unsigned char *,unsigned long long);
int __wrap_init_random_number(DRNG_ctx *c,const unsigned char *s,unsigned long long n)
{ return fail_init?-1:__real_init_random_number(c,s,n); }
int __real_get_random_number(DRNG_ctx *,unsigned char *,unsigned long long);
int __wrap_get_random_number(DRNG_ctx *c,unsigned char *o,unsigned long long n)
{ return fail_generate?-1:__real_get_random_number(c,o,n); }
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{
    (void)ctx;
    ++rng_calls;
    for(size_t i=0;i<n;++i){seed=seed*1664525u+1013904223u;out[i]=(uint8_t)(seed>>24);}
    return rng_calls==rng_fail?-1:0;
}
static void reset(void)
{xof_calls=xof_fail=rng_calls=rng_fail=inverse_calls=inverse_fail=judge_calls=judge_fail=0;seed=123;}
static int same(const uint8_t *p,size_t n,uint8_t v)
{for(size_t i=0;i<n;++i)if(p[i]!=v)return 0;return 1;}
#define CHECK(c) do {if(!(c)){fprintf(stderr,"NEV fault line %d\n",__LINE__);return 1;}}while(0)
int main(void)
{
    const pqc_kex *k=pqc_ngcc_nev_ake_algorithm();
    uint8_t pk[672],sk[1360],pka[672],pkb[672],ska[1360],skb[1360],m1[1344],m2[1344],out[1344],key[16];
    uint8_t ida[16]={1},idb[16]={2};
    uint8_t *a=malloc(k->session_bytes),*b=malloc(k->session_bytes),*backup=malloc(k->session_bytes);
    CHECK(a&&b&&backup);
    reset();CHECK(!pqc_nev_keypair_with_rng(pka,672,ska,1360,random_bytes,NULL));
    CHECK(!pqc_nev_keypair_with_rng(pkb,672,skb,1360,random_bytes,NULL));
    unsigned verified=0;
    for(unsigned operation=0;operation<4;++operation) {
        /* Recreate the same valid starting state before each failure point. */
        CHECK(!k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,pkb,672,ida,16,idb,16));
        CHECK(!k->session_init(b,k->session_bytes,PQC_KEX_RESPONDER,skb,1360,pka,672,ida,16,idb,16));
        size_t written=0,keylen=0;
        reset();
        if(operation>=2) CHECK(pqc_nev_step_with_rng(a,k->session_bytes,NULL,0,m1,1344,&written,NULL,0,&keylen,random_bytes,NULL)==0);
        if(operation==3) CHECK(pqc_nev_step_with_rng(b,k->session_bytes,m1,1344,m2,1344,&written,key,16,&keylen,random_bytes,NULL)==1);
        memcpy(backup,operation==2?b:a,k->session_bytes);
        unsigned baseline_xof=0,baseline_rng=0;
        for(unsigned pass=0;pass<3;++pass) {
            unsigned count=pass==0?1:pass==1?baseline_xof:baseline_rng;
            for(unsigned point=1;point<=count;++point) {
                memcpy(a,backup,k->session_bytes);reset();
                if(pass==1)xof_fail=point;
                if(pass==2)rng_fail=point;
                memset(pk,0xa5,sizeof(pk));memset(sk,0xa5,sizeof(sk));
                memset(out,0xa5,sizeof(out));memset(key,0xa5,sizeof(key));
                written=keylen=77;
                int rc;
                if(operation==0)rc=pqc_nev_keypair_with_rng(pk,672,sk,1360,random_bytes,NULL);
                else rc=pqc_nev_step_with_rng(a,k->session_bytes,
                         operation==1?NULL:operation==2?m1:m2,operation==1?0:1344,
                         out,1344,&written,key,16,&keylen,random_bytes,NULL);
                if(pass==0) {
                    CHECK(rc==(operation<2?0:1));baseline_xof=xof_calls;baseline_rng=rng_calls;
                } else {
                    CHECK(rc==-1);++verified;
                    CHECK(same(out,sizeof(out),0xa5)&&same(key,sizeof(key),0xa5));
                    if(operation==0)CHECK(same(pk,sizeof(pk),0xa5)&&same(sk,sizeof(sk),0xa5));
                    else CHECK(same(a,k->session_bytes,0)&&!written&&!keylen);
                    if(pass==1)CHECK(xof_calls==point);
                    if(pass==2)CHECK(rng_calls==point);
                }
            }
        }
    }
    reset();inverse_fail=1;
    CHECK(pqc_nev_keypair_with_rng(pk,672,sk,1360,random_bytes,NULL)==-1 && inverse_calls==256 && judge_calls==0);
    reset();judge_fail=1;
    CHECK(pqc_nev_keypair_with_rng(pk,672,sk,1360,random_bytes,NULL)==-1 && inverse_calls+judge_calls==256);
    reset();
    for(unsigned i=0;i<3;++i) {
        fail_os=i==0;fail_init=i==1;fail_generate=i==2;
        memset(pk,0xa5,sizeof(pk));memset(sk,0xa5,sizeof(sk));
        CHECK(k->keypair(pk,672,sk,1360)==-1 && same(pk,sizeof(pk),0xa5)&&same(sk,sizeof(sk),0xa5));
    }
    fail_os=fail_init=fail_generate=0;
    free(a);free(b);free(backup);
    printf("NEV failures: %u XOF/callback points, 3 system-DRNG failures, bounded 256-nonce inversion paths PASS\n",verified);
    return 0;
}
