/* Adapted from TriQ-KEM-128 (kem-37) and TriQ-KEX-128 (kex-09),
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043. Shared mathematics;
 * each submitted hash and stream suite retains its own byte conventions. */
#include "internal.h"
#include "code.h"
#include "poly/gf2x.h"
#include <string.h>

enum { MUL_WORDS=4852 }; /* 4*255 + 8*(255+128+64+32). */
static int mul(uint64_t *out,const uint64_t *a,const uint64_t *b)
{
    uint64_t work[MUL_WORDS];
    int rc=pqc_gf2x_mul_cyclic(out,a,b,PARAM_N,work,MUL_WORDS);
    pqc_secure_clear(work,sizeof(work));return rc;
}
static int public_vectors(unsigned suite,uint64_t *h,uint64_t *s,const uint8_t *pk)
{
    pqc_triq128_xof ctx;int rc=-1;
    memset(h,0,VEC_N_SIZE_64*8);memset(s,0,VEC_N_SIZE_64*8);
    if(pqc_triq128_xof_init(&ctx,suite,pk,16,1)||pqc_triq128_xof_bytes(&ctx,(uint8_t*)h,VEC_N_SIZE_BYTES))goto cleanup;
    h[VEC_N_SIZE_64-1]&=(UINT64_C(1)<<(PARAM_N%64))-1;
    memcpy(s,pk+16,VEC_N_SIZE_BYTES);rc=0;
cleanup:
    pqc_secure_clear(&ctx,sizeof(ctx));return rc;
}
int pqc_triq128_public_canonical(const uint8_t *pk)
{return pk&&((pk[PQC_TRIQ128_PK-1]&0xe0u)==0);}
int pqc_triq128_pke_keypair(unsigned suite,uint8_t *pk,uint8_t *sk,const uint8_t *seed)
{
    uint8_t seeds[32];pqc_triq128_xof ctx;
    uint64_t x[VEC_N_SIZE_64],y[VEC_N_SIZE_64],h[VEC_N_SIZE_64]={0},s[VEC_N_SIZE_64];int rc=-1;
    if(pqc_triq128_hash(suite,seeds,32,seed,16,2)||pqc_triq128_xof_init(&ctx,suite,seeds,16,1))goto cleanup;
    if(pqc_triq128_sample_secret(&ctx,y,PARAM_OMEGA)||pqc_triq128_sample_secret(&ctx,x,PARAM_OMEGA))goto cleanup;
    if(pqc_triq128_xof_init(&ctx,suite,seeds+16,16,1)||pqc_triq128_xof_bytes(&ctx,(uint8_t*)h,VEC_N_SIZE_BYTES))goto cleanup;
    h[VEC_N_SIZE_64-1]&=(UINT64_C(1)<<(PARAM_N%64))-1;
    if(mul(s,y,h))goto cleanup;
    for(unsigned i=0;i<VEC_N_SIZE_64;++i)s[i]^=x[i];
    memcpy(pk,seeds+16,16);memcpy(pk+16,s,VEC_N_SIZE_BYTES);memcpy(sk,seeds,16);rc=0;
cleanup:
    pqc_secure_clear(seeds,sizeof(seeds));pqc_secure_clear(&ctx,sizeof(ctx));
    pqc_secure_clear(x,sizeof(x));pqc_secure_clear(y,sizeof(y));pqc_secure_clear(h,sizeof(h));pqc_secure_clear(s,sizeof(s));return rc;
}
int pqc_triq128_pke_enc(unsigned suite,ciphertext_pke_t *ct,const uint8_t *pk,const uint8_t *message,const uint8_t *theta)
{
    uint64_t h[VEC_N_SIZE_64],s[VEC_N_SIZE_64],r1[VEC_N_SIZE_64],r2[VEC_N_SIZE_64],e[VEC_N_SIZE_64],tmp[VEC_N_SIZE_64],m[2];
    pqc_triq128_xof ctx;int rc=-1;
    if(!pqc_triq128_public_canonical(pk))goto cleanup;
    if(pqc_triq128_xof_init(&ctx,suite,theta,16,1)||public_vectors(suite,h,s,pk))goto cleanup;
    if(pqc_triq128_sample_bd(&ctx,r2,PARAM_OMEGA_R)||pqc_triq128_sample_fixed(&ctx,e,PARAM_OMEGA_E)||pqc_triq128_sample_bd(&ctx,r1,PARAM_OMEGA_R))goto cleanup;
    if(mul(ct->u,r2,h)||mul(tmp,r2,s))goto cleanup;
    for(unsigned i=0;i<VEC_N_SIZE_64;++i)ct->u[i]^=r1[i];
    memcpy(m,message,16);memset(ct->v,0,sizeof(ct->v));if(code_encode(ct->v,m))goto cleanup;
    for(unsigned i=0;i<VEC_N1N2_SIZE_64;++i)ct->v[i]^=tmp[i]^e[i];
    rc=0;
cleanup:
    pqc_secure_clear(h,sizeof(h));pqc_secure_clear(s,sizeof(s));pqc_secure_clear(r1,sizeof(r1));
    pqc_secure_clear(r2,sizeof(r2));pqc_secure_clear(e,sizeof(e));pqc_secure_clear(tmp,sizeof(tmp));
    pqc_secure_clear(m,sizeof(m));pqc_secure_clear(&ctx,sizeof(ctx));return rc;
}
int pqc_triq128_pke_dec(unsigned suite,uint8_t *message,const uint8_t *sk,const ciphertext_pke_t *ct)
{
    uint64_t y[VEC_N_SIZE_64],tmp[VEC_N_SIZE_64],m[2]={0};pqc_triq128_xof ctx;int rc=-1;
    if(pqc_triq128_xof_init(&ctx,suite,sk,16,1)||pqc_triq128_sample_secret(&ctx,y,PARAM_OMEGA)||mul(tmp,y,ct->u))goto cleanup;
    for(unsigned i=0;i<VEC_N1N2_SIZE_64;++i)tmp[i]^=ct->v[i];
    if(code_decode(m,tmp))goto cleanup;
    memcpy(message,m,16);rc=0;
cleanup:
    pqc_secure_clear(y,sizeof(y));pqc_secure_clear(tmp,sizeof(tmp));pqc_secure_clear(m,sizeof(m));
    pqc_secure_clear(&ctx,sizeof(ctx));return rc;
}
void pqc_triq128_ct_encode(uint8_t *ct,const ciphertext_kem_t *c)
{
    memcpy(ct,c->c_pke.u,VEC_N_SIZE_BYTES);memcpy(ct+VEC_N_SIZE_BYTES,c->c_pke.v,VEC_N1N2_SIZE_BYTES);
    memcpy(ct+VEC_N_SIZE_BYTES+VEC_N1N2_SIZE_BYTES,c->salt,SALT_BYTES);
}
void pqc_triq128_ct_decode(ciphertext_kem_t *c,const uint8_t *ct)
{
    memset(c,0,sizeof(*c));memcpy(c->c_pke.u,ct,VEC_N_SIZE_BYTES);
    memcpy(c->c_pke.v,ct+VEC_N_SIZE_BYTES,VEC_N1N2_SIZE_BYTES);memcpy(c->salt,ct+VEC_N_SIZE_BYTES+VEC_N1N2_SIZE_BYTES,SALT_BYTES);
}
