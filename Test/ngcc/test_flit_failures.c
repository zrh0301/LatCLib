/* New FLIT API operational-error contract: no exploit or external input. */
#include "../../alg/ngcc_flit/internal.h"
#include "../../alg/ngcc_flit/reference/poly.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include "poly/gf2x.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FLIT failure contract line %d mode %u step %u\n",__LINE__,mode,fail_at); return 1; } } while (0)
static unsigned mode,fail_at,calls,force_inverse,nonce_count;
static uint8_t nonces[256];
int __real_sm3hash(int,const unsigned char *,unsigned long long,unsigned char *);
int __real_pseudohash(int,const unsigned char *,unsigned long long,unsigned char *);
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __real_pqc_flit_poly_baseinv(poly *,const poly *);
int __real_pqc_gf2x_mul_cyclic(uint64_t *,const uint64_t *,const uint64_t *,size_t,uint64_t *,size_t);
int __wrap_pqc_gf2x_mul_cyclic(uint64_t *out,const uint64_t *a,const uint64_t *b,
                               size_t nbits,uint64_t *workspace,size_t words)
{
    if (mode==4&&++calls==fail_at) return -1;
    return __real_pqc_gf2x_mul_cyclic(out,a,b,nbits,workspace,words);
}
int __wrap_sm3hash(int bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{
    if (mode==1&&++calls==fail_at) return -1;
    return __real_sm3hash(bits,in,n,out);
}
int __wrap_pseudohash(int bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{
    if (mode==2&&++calls==fail_at) return -1;
    return __real_pseudohash(bits,in,n,out);
}
int __wrap_pseudoXOF(unsigned long long bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{
    if (mode==3&&++calls==fail_at) return -1;
    if (force_inverse&&n==33*8) {
        if (nonces[in[32]]) return -1;
        nonces[in[32]]=1; ++nonce_count;
    }
    return __real_pseudoXOF(bits,in,n,out);
}
int __wrap_pqc_flit_poly_baseinv(poly *r,const poly *a)
{ return force_inverse ? -1 : __real_pqc_flit_poly_baseinv(r,a); }
typedef struct { DRNG_ctx state; unsigned calls,fail_at; } random_state;
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{
    random_state *s=ctx;
    if (++s->calls==s->fail_at) return -1;
    return get_random_number(&s->state,out,(unsigned long long)n*8);
}
static uint8_t pk[615],sk[1351],ct[512],ss[32];
static uint8_t out_pk[615],out_sk[1351],out_ct[512],out_ss[32];
static int zero(const uint8_t *p,size_t n)
{ for(size_t i=0;i<n;++i) if(p[i]) return 0; return 1; }
static int operation(unsigned op,unsigned random_fail)
{
    uint8_t seed[64]={71}; random_state s;
    s.calls=0; s.fail_at=random_fail;
    if (init_random_number(&s.state,seed,64)) return -9;
    memset(out_pk,0xa5,sizeof(out_pk)); memset(out_sk,0xa5,sizeof(out_sk));
    memset(out_ct,0xa5,sizeof(out_ct)); memset(out_ss,0xa5,sizeof(out_ss));
    if (op==0) return pqc_flit_keypair_with_rng(out_pk,615,out_sk,1351,random_bytes,&s);
    if (op==1) return pqc_flit_encaps_with_rng(out_ct,512,out_ss,32,pk,615,random_bytes,&s);
    return pqc_flit_decaps_checked(out_ss,32,ct,512,sk,1351);
}
static int cleared(unsigned op)
{
    return op==0 ? zero(out_pk,615)&&zero(out_sk,1351) :
           op==1 ? zero(out_ct,512)&&zero(out_ss,32) : zero(out_ss,32);
}
int main(void)
{
    uint8_t seed[64]={71}; random_state s;
    s.calls=0; s.fail_at=0; CHECK(!init_random_number(&s.state,seed,64));
    CHECK(!pqc_flit_keypair_with_rng(pk,615,sk,1351,random_bytes,&s));
    CHECK(!pqc_flit_encaps_with_rng(ct,512,ss,32,pk,615,random_bytes,&s));
    unsigned checked=0;
    for (unsigned op=0;op<3;++op) {
        for (mode=1;mode<=4;++mode) {
            fail_at=0; calls=0; CHECK(!operation(op,0));
            unsigned total=calls;
            for (fail_at=1;fail_at<=total;++fail_at) {
                calls=0; CHECK(operation(op,0)); CHECK(cleared(op)); ++checked;
            }
        }
    }
    mode=0; fail_at=0;
    CHECK(operation(0,1)); CHECK(cleared(0));
    CHECK(operation(0,2)); CHECK(cleared(0));
    CHECK(operation(1,1)); CHECK(cleared(1)); checked+=3;
    force_inverse=1; nonce_count=0; memset(nonces,0,sizeof(nonces));
    CHECK(operation(0,0)); CHECK(cleared(0)); CHECK(nonce_count==255);
    force_inverse=0;
    CHECK(!operation(0,0)); CHECK(!operation(1,0)); CHECK(!operation(2,0));
    CHECK(!memcmp(out_ss,ss,32));
    printf("FLIT128: %u primitive/RNG failures clear outputs; 255 distinct nonce attempts bounded\n",checked);
    return 0;
}
