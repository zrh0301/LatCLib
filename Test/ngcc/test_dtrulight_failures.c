#include "../../alg/ngcc_dtrulight/internal.h"
#include "../../alg/ngcc_dtrulight/reference/poly.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
static unsigned calls,fail_at,hit,inv_fail,inv_calls,multiply_calls,after_failure_mul;
static int active;
static int fault(void)
{
    if(!active) return 0;
    ++calls;
    if(calls==fail_at) { ++hit; return 1; }
    return 0;
}
int __real_pseudohash(int,const unsigned char*,unsigned long long,unsigned char*);
int __wrap_pseudohash(int bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{
    if(fault()) { memset(out,0xa6,(bits+7)/8); return -89; }
    return __real_pseudohash(bits,in,n,out);
}
int __real_pseudoXOF(unsigned long long,const unsigned char*,unsigned long long,unsigned char*);
int __wrap_pseudoXOF(unsigned long long bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{
    if(fault()) { memset(out,0xa6,(size_t)((bits+7)/8)); return -89; }
    return __real_pseudoXOF(bits,in,n,out);
}
int __real_init_random_number(DRNG_ctx*,const unsigned char*,unsigned long long);
int __wrap_init_random_number(DRNG_ctx *r,const unsigned char *seed,unsigned long long n)
{ if(fault()) return -89; return __real_init_random_number(r,seed,n); }
int __real_get_random_number(DRNG_ctx*,unsigned char*,unsigned long long);
int __wrap_get_random_number(DRNG_ctx *r,unsigned char *out,unsigned long long n)
{
    if(fault()) { memset(out,0xa6,(size_t)((n+7)/8)); return -89; }
    return __real_get_random_number(r,out,n);
}
int __real_pqc_randombytes(uint8_t*,size_t,pqc_rng_func,void*);
int __wrap_pqc_randombytes(uint8_t *out,size_t n,pqc_rng_func rng,void *ctx)
{
    if(fault()) { memset(out,0xa6,n); return -89; }
    if(rng) return __real_pqc_randombytes(out,n,rng,ctx);
    for(size_t i=0;i<n;++i) out[i]=(uint8_t)(17+3*i);
    return 0;
}
int __real_pqc_dtrulight_poly_baseinv(poly*,const poly*);
int __wrap_pqc_dtrulight_poly_baseinv(poly *out,const poly *in)
{
    ++inv_calls;
    if(inv_fail) { --inv_fail; return 1; }
    return __real_pqc_dtrulight_poly_baseinv(out,in);
}
void __real_pqc_dtrulight_poly_basemul(poly*,const poly*,const poly*);
void __wrap_pqc_dtrulight_poly_basemul(poly *out,const poly *a,const poly *b)
{
    ++multiply_calls;
    if(inv_calls==1) ++after_failure_mul;
    __real_pqc_dtrulight_poly_basemul(out,a,b);
}
static int zero(const uint8_t *p,size_t n)
{ for(size_t i=0;i<n;++i) if(p[i]) return 0; return 1; }
static uint8_t pk[640],sk[864],ct[512],ss[32],out_pk[640],out_sk[864],out_ct[512],out_ss[32];
static int invoke(unsigned op)
{
    const pqc_kem *a=pqc_ngcc_dtrulight_algorithm();
    if(op==0) return a->keypair(out_pk,out_sk);
    if(op==1) return a->encaps(out_ct,out_ss,pk);
    return a->decaps(out_ss,ct,sk);
}
int main(void)
{
    const pqc_kem *a=pqc_ngcc_dtrulight_algorithm();
    if(a->keypair(pk,sk)||a->encaps(ct,ss,pk)) return 1;
    unsigned total=0;
    for(unsigned op=0;op<3;++op) {
        active=1;calls=0;fail_at=0;
        if(invoke(op)) return 1;
        unsigned sites=calls;
        if(!sites) return 1;
        for(unsigned site=1;site<=sites;++site) {
            memset(out_pk,0xa5,sizeof(out_pk)); memset(out_sk,0xa5,sizeof(out_sk));
            memset(out_ct,0xa5,sizeof(out_ct)); memset(out_ss,0xa5,sizeof(out_ss));
            calls=0;hit=0;fail_at=site;
            int rc=invoke(op);
            int cleared=op==0?zero(out_pk,640)&&zero(out_sk,864):
                        op==1?zero(out_ct,512)&&zero(out_ss,32):zero(out_ss,32);
            if(!rc||hit!=1||!cleared) {
                fprintf(stderr,"DTRU fault op=%u site=%u rc=%d hit=%u cleared=%d\n",op,site,rc,hit,cleared);
                return 1;
            }
            ++total;
        }
        active=0;fail_at=0;
        printf("DTRU operation %u: %u failing primitive call sites passed\n",op,sites);
    }
    /* Ordinary resampling regression: a failed inverse must never be multiplied.
     * The wrapper returns failure without initializing its output, like the source. */
    inv_fail=1;inv_calls=0;multiply_calls=0;after_failure_mul=0;
    if(a->keypair(out_pk,out_sk)||inv_calls<2||after_failure_mul||multiply_calls!=1) return 1;
    if(a->encaps(out_ct,out_ss,out_pk)||a->decaps(ss,out_ct,out_sk)||memcmp(ss,out_ss,32)) return 1;
    inv_fail=256;inv_calls=0;multiply_calls=0;after_failure_mul=0;
    memset(out_pk,0xa5,640);memset(out_sk,0xa5,864);
    if(!a->keypair(out_pk,out_sk)||inv_calls!=256||multiply_calls||!zero(out_pk,640)||!zero(out_sk,864)) return 1;
    printf("DTRU-Light: %u RNG/hash/XOF faults and inverse retry/exhaustion passed\n",total);
    return 0;
}
