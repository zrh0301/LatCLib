/* DKEM-128 SM3, pinned ngcc-harness commit12facd9ffd2909f546b04cef427d425f5d615043.
 * ICCS submission support has no-warranty notices; no separate permissive
 * candidate grant inferred. Rewritten around shared field/NTT/CBD/XOF kernels.
 * Signal reconstruction intentionally truncates, unlike ciphertext decompression. */
#include "internal.h"
#include "poly/poly16.h"
#include "poly/ntt16.h"
#include "util/secure_clear.h"
#include <string.h>
typedef struct {int16_t c[256];} poly;
static const fp16_ctx field={3329,62209,9,1353};
static void reduce(poly *p){fp16_poly_barrett(p->c,256,&field);}
static void canonical(poly *p){reduce(p);fp16_poly_caddq(p->c,256,&field);}
static void transform(poly *a,int inverse)
{
    reduce(a);
    if(inverse)pqc_invntt256_interleaved_tomont(a->c);
    else pqc_ntt256_interleaved(a->c);
}
static int multiply(poly *out,const poly *a,const poly *b)
{return pqc_ntt256_interleaved_mont_mul(out->c,a->c,b->c);}
static int dot(poly *out,const poly a[2],const poly b[2])
{
    poly t;int rc=multiply(out,a,b);if(!rc)rc=multiply(&t,a+1,b+1);
    if(!rc){fp16_poly_add(out->c,out->c,t.c,256);reduce(out);}
    pqc_secure_clear(&t,sizeof(t));return rc;
}
static int sample(poly *p,const uint8_t seed[32],unsigned nonce)
{
    uint8_t input[33],bytes[192];memcpy(input,seed,32);input[32]=(uint8_t)nonce;
    int rc=pqc_dkem_xof(bytes,192,input,33);
    if(!rc)fp16_poly_cbd_contiguous(p->c,256,bytes,3);
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));return rc;
}
static int matrix(poly a[2][2],const uint8_t seed[32],int transpose)
{
    uint8_t input[34],bytes[168];pqc_ngcc_xof x={0};int rc=-1;
    memcpy(input,seed,32);
    for(unsigned i=0;i<2;++i)for(unsigned j=0;j<2;++j){
        input[32]=(uint8_t)(transpose?i:j);input[33]=(uint8_t)(transpose?j:i);
        if(pqc_ngcc_xof_init(&x,input,34))goto cleanup;
        size_t count=0;
        /* Public matrix seed; cap exceptional work at8064 XOF bytes. Every
         * 168-byte chunk ends on a complete12-bit candidate pair. */
        for(unsigned block=0;count<256&&block<48;++block){
            if(pqc_ngcc_xof_bytes(&x,bytes,168))goto cleanup;
            count+=fp16_poly_rej_uniform12(a[i][j].c+count,256-count,bytes,168,&field);
        }
        pqc_ngcc_xof_clear(&x);if(count!=256)goto cleanup;
    }
    rc=0;
cleanup:
    pqc_ngcc_xof_clear(&x);pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));return rc;
}
void pqc_dkem_signal(uint8_t sig[128],const int16_t k[256],const uint8_t coins[32])
{
    poly t;for(unsigned i=0;i<256;++i)t.c[i]=(int16_t)(k[i]-((coins[i/8]>>(i&7))&1));
    canonical(&t);fp16_poly_compress(sig,t.c,256,4,&field);pqc_secure_clear(&t,sizeof(t));
}
void pqc_dkem_derive(uint8_t ss[32],const int16_t k[256],const uint8_t sig[128])
{
    poly t;fp16_poly_decode(t.c,sig,256,4);
    for(unsigned i=0;i<256;++i)t.c[i]=(int16_t)(k[i]-(((uint32_t)t.c[i]*3329)>>4));
    canonical(&t);memset(ss,0,32);
    for(unsigned i=0;i<256;++i){
        int16_t centered=(int16_t)(t.c[i]-3329*(t.c[i]>1664));
        ss[i/8]|=(uint8_t)(((uint16_t)centered&1u)<<(i&7));
    }
    pqc_secure_clear(&t,sizeof(t));
}
int pqc_dkem_pke_keypair(uint8_t pk[800],uint8_t sk[768],const uint8_t seed[32])
{
    uint8_t expanded[64];poly a[2][2],s[2],e[2],p;int rc=-1;
    if(pqc_dkem_xof(expanded,64,seed,32)||matrix(a,expanded,0))goto cleanup;
    for(unsigned i=0;i<2;++i){if(sample(s+i,expanded+32,i)||sample(e+i,expanded+32,i+2))goto cleanup;transform(s+i,0);transform(e+i,0);}
    for(unsigned i=0;i<2;++i){
        if(dot(&p,a[i],s))goto cleanup;
        fp16_poly_tomont(p.c,256,&field);fp16_poly_add(p.c,p.c,e[i].c,256);canonical(&p);
        fp16_poly_encode(pk+384*i,p.c,256,12);canonical(s+i);fp16_poly_encode(sk+384*i,s[i].c,256,12);
    }
    memcpy(pk+768,expanded,32);rc=0;
cleanup:
    pqc_secure_clear(expanded,sizeof(expanded));pqc_secure_clear(a,sizeof(a));pqc_secure_clear(s,sizeof(s));
    pqc_secure_clear(e,sizeof(e));pqc_secure_clear(&p,sizeof(p));return rc;
}
int pqc_dkem_pke_enc(uint8_t ct[768],uint8_t ss[32],const uint8_t pk[800],const uint8_t coins[64])
{
    poly a[2][2],s[2],e[2],pa[2],pb,k,noise;int rc=-1;
    if(matrix(a,pk+768,1))goto cleanup;
    for(unsigned i=0;i<2;++i){
        fp16_poly_decode(pa[i].c,pk+384*i,256,12);reduce(pa+i);
        if(sample(s+i,coins,i)||sample(e+i,coins,i+2))goto cleanup;
        transform(s+i,0);
    }
    for(unsigned i=0;i<2;++i){
        if(dot(&pb,a[i],s))goto cleanup;
        transform(&pb,1);fp16_poly_add(pb.c,pb.c,e[i].c,256);canonical(&pb);
        fp16_poly_compress(ct+320*i,pb.c,256,10,&field);
    }
    if(dot(&k,pa,s)||sample(&noise,coins,4))goto cleanup;
    transform(&k,1);fp16_poly_add(k.c,k.c,noise.c,256);fp16_poly_add(k.c,k.c,k.c,256);reduce(&k);
    pqc_dkem_signal(ct+640,k.c,coins+32);pqc_dkem_derive(ss,k.c,ct+640);rc=0;
cleanup:
    pqc_secure_clear(a,sizeof(a));pqc_secure_clear(s,sizeof(s));pqc_secure_clear(e,sizeof(e));
    pqc_secure_clear(pa,sizeof(pa));pqc_secure_clear(&pb,sizeof(pb));pqc_secure_clear(&k,sizeof(k));pqc_secure_clear(&noise,sizeof(noise));return rc;
}
int pqc_dkem_pke_dec(uint8_t ss[32],const uint8_t ct[768],const uint8_t sk[768])
{
    poly s[2],p[2],k;
    for(unsigned i=0;i<2;++i){
        fp16_poly_decode(s[i].c,sk+384*i,256,12);reduce(s+i);
        fp16_poly_decompress(p[i].c,ct+320*i,256,10,&field);transform(p+i,0);
    }
    int rc=dot(&k,s,p);
    if(!rc){transform(&k,1);fp16_poly_add(k.c,k.c,k.c,256);reduce(&k);pqc_dkem_derive(ss,k.c,ct+640);}
    pqc_secure_clear(s,sizeof(s));pqc_secure_clear(p,sizeof(p));pqc_secure_clear(&k,sizeof(k));return rc;
}
