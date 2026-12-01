#include "internal.h"
#include "sym/sm3.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"line %d: %s\n",__LINE__,#c); return 1; } } while (0)
static size_t calls[4], fail_at;
static unsigned fail_kind=99;
static int hit(unsigned kind) { ++calls[kind]; return kind==fail_kind && calls[kind]==fail_at; }
void *__real_malloc(size_t);
void *__real_calloc(size_t,size_t);
void *__real_realloc(void*,size_t);
void *__wrap_malloc(size_t n) { return hit(0)?NULL:__real_malloc(n); }
void *__wrap_calloc(size_t n,size_t s) { return hit(0)?NULL:__real_calloc(n,s); }
void *__wrap_realloc(void *p,size_t n) { return hit(0)?NULL:__real_realloc(p,n); }
int __real_sm3_init(sm3_ctx*);
int __real_sm3_update(sm3_ctx*,const void*,size_t);
int __real_sm3_final(uint8_t*,sm3_ctx*);
int __wrap_sm3_init(sm3_ctx *c) { int fail=hit(1); int rc=__real_sm3_init(c); return fail?0:rc; }
int __wrap_sm3_update(sm3_ctx *c,const void *p,size_t n) { int fail=hit(2); int rc=__real_sm3_update(c,p,n);return fail?0:rc; }
int __wrap_sm3_final(uint8_t *o,sm3_ctx *c) { int fail=hit(3);int rc=__real_sm3_final(o,c);return fail?0:rc; }
static void reset(unsigned kind,size_t at) { memset(calls,0,sizeof(calls));fail_kind=kind;fail_at=at; }
static int random_bytes(void *ctx,uint8_t *out,size_t n) {
    uint64_t *x=ctx;for(size_t i=0;i<n;++i){*x=*x*UINT64_C(6364136223846793005)+1;out[i]=(uint8_t)(*x>>32);}return 0;
}
static int bad_rng(void *ctx,uint8_t *out,size_t n) { (void)ctx;memset(out,0xa5,n);return -1; }
static int excluded_rng(void *ctx,uint8_t *out,size_t n) { ++*(size_t*)ctx;memset(out,0xff,n);return 0; }
static int uniform(const uint8_t *p,size_t n,uint8_t x) { for(size_t i=0;i<n;++i)if(p[i]!=x)return 0;return 1; }
int main(void) {
    uint8_t pk[32],sk[32],sig[CHINITH_SIG_BYTES],work[CHINITH_SIG_BYTES+1],m[33],changed_pk[32],changed_sk[32];
    size_t n=0, sign_counts[4],verify_counts[4],faults=0;
    uint64_t state=123;
    for(size_t i=0;i<sizeof(m);++i)m[i]=(uint8_t)(17*i);
    CHECK(pqc_ngcc_chinith_keypair_rng(pk,sizeof(pk),sk,sizeof(sk),random_bytes,&state)==0);
    reset(99,0);state=99;
    CHECK(pqc_ngcc_chinith_signature_rng(sig,sizeof(sig),&n,m,sizeof(m),sk,sizeof(sk),random_bytes,&state)==0);
    CHECK(n==sizeof(sig));memcpy(sign_counts,calls,sizeof(calls));
    reset(99,0);CHECK(pqc_ngcc_chinith_verify(sig,n,m,sizeof(m),pk,sizeof(pk))==0);memcpy(verify_counts,calls,sizeof(calls));
    for(unsigned operation=0;operation<2;++operation) {
        const size_t *total=operation?verify_counts:sign_counts;
        for(unsigned kind=0;kind<4;++kind) {
            CHECK(total[kind]>0);
            size_t iterations=kind==0?total[kind]:3;
            for(size_t j=0;j<iterations;++j) {
                size_t at=kind==0?j+1:j==0?1:j==1?(total[kind]+1)/2:total[kind];
                reset(kind,at);state=99;n=77;
                if(operation) CHECK(pqc_ngcc_chinith_verify(sig,sizeof(sig),m,sizeof(m),pk,sizeof(pk))!=0);
                else {
                    memset(work,0xa5,sizeof(work));
                    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES,&n,m,sizeof(m),sk,sizeof(sk),random_bytes,&state)!=0);
                    CHECK(n==0 && uniform(work,CHINITH_SIG_BYTES,0) && work[CHINITH_SIG_BYTES]==0xa5);
                }
                CHECK(calls[kind]>=at);++faults;
            }
        }
    }
    reset(99,0);
    const size_t positions[]={0,5759,5760,5781,5782,6007,6008,6027,6028,6047,6048,11807,11808,11827,11828,11859,11860,11863};
    for(size_t i=0;i<sizeof(positions)/sizeof(positions[0]);++i) {
        memcpy(work,sig,sizeof(sig));work[positions[i]]^=1;
        CHECK(pqc_ngcc_chinith_verify(work,sizeof(sig),m,sizeof(m),pk,sizeof(pk))!=0);
    }
    m[0]^=1;CHECK(pqc_ngcc_chinith_verify(sig,sizeof(sig),m,sizeof(m),pk,sizeof(pk))!=0);m[0]^=1;
    memcpy(changed_pk,pk,sizeof(pk));changed_pk[31]^=1;
    CHECK(pqc_ngcc_chinith_verify(sig,sizeof(sig),m,sizeof(m),changed_pk,sizeof(pk))!=0);
    CHECK(pqc_ngcc_chinith_verify(sig,sizeof(sig)-1,m,sizeof(m),pk,sizeof(pk))!=0);
    CHECK(pqc_ngcc_chinith_verify(sig,sizeof(sig),m,sizeof(m),pk,sizeof(pk)-1)!=0);
    CHECK(pqc_ngcc_chinith_verify(sig,sizeof(sig),NULL,1,pk,sizeof(pk))!=0);
    CHECK(pqc_ngcc_chinith_verify(sig,sizeof(sig),m,(UINT64_C(1)<<60)+1,pk,sizeof(pk))!=0);
    memset(work,0xa5,sizeof(work));n=77;
    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES-1,&n,m,sizeof(m),sk,sizeof(sk),random_bytes,&state)!=0);
    CHECK(n==77 && uniform(work,sizeof(work),0xa5));
    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES,&n,m,sizeof(m),sk,sizeof(sk)-1,random_bytes,&state)!=0);
    CHECK(n==77 && uniform(work,sizeof(work),0xa5));
    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES,&n,NULL,1,sk,sizeof(sk),random_bytes,&state)!=0);
    CHECK(n==77 && uniform(work,sizeof(work),0xa5));
    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES,&n,m,(UINT64_C(1)<<60)+1,sk,sizeof(sk),random_bytes,&state)!=0);
    CHECK(n==77 && uniform(work,sizeof(work),0xa5));
    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES,&n,m,sizeof(m),sk,sizeof(sk),bad_rng,NULL)!=0);
    CHECK(n==0 && uniform(work,CHINITH_SIG_BYTES,0));
    memcpy(changed_sk,sk,sizeof(sk));changed_sk[16]|=3;
    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES,&n,m,sizeof(m),changed_sk,sizeof(sk),random_bytes,&state)!=0);
    CHECK(n==0 && uniform(work,CHINITH_SIG_BYTES,0));
    memset(changed_pk,0xa5,sizeof(pk));memset(changed_sk,0xa5,sizeof(sk));
    CHECK(pqc_ngcc_chinith_keypair_rng(changed_pk,sizeof(pk),changed_sk,sizeof(sk),bad_rng,NULL)!=0);
    CHECK(uniform(changed_pk,sizeof(pk),0) && uniform(changed_sk,sizeof(sk),0));
    size_t rejection_calls=0;
    CHECK(pqc_ngcc_chinith_keypair_rng(changed_pk,sizeof(pk),changed_sk,sizeof(sk),excluded_rng,&rejection_calls)!=0);
    CHECK(rejection_calls==128 && uniform(changed_pk,sizeof(pk),0) && uniform(changed_sk,sizeof(sk),0));
    CHECK(pqc_ngcc_chinith_signature_rng(work,CHINITH_SIG_BYTES,&n,NULL,0,sk,sizeof(sk),random_bytes,&state)==0);
    CHECK(pqc_ngcc_chinith_verify(work,n,NULL,0,pk,sizeof(pk))==0);
    printf("Chinith: %zu allocation/hash fault points, 2 RNG failure cases, bounded rejection, %zu signature mutations and contracts passed\n",faults,sizeof(positions)/sizeof(positions[0]));
    return 0;
}
