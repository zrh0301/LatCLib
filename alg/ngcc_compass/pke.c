/* COMPASS-KEM-128 SM3 reference, derived from ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043 / kem-11. ICCS supplied submission
 * software without warranty; no separate permissive candidate license found.
 * Shared arithmetic preserves the original NTT-domain secret-key encoding.
 * The small-secret Biased-MLWR proof gap is not resolved by this integration. */
#include "internal.h"
#include "poly/poly16.h"
#include "poly/ntt16.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>
typedef struct { int16_t c[256]; } poly;
static const fp16_ctx field={3329,62209,9,1353};
static void reduce(poly *a) { fp16_poly_barrett(a->c,256,&field); }
static void canonical(poly *a) { reduce(a);fp16_poly_caddq(a->c,256,&field); }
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
    poly t;int rc=multiply(out,a,b);
    if(!rc)rc=multiply(&t,a+1,b+1);
    if(!rc){fp16_poly_add(out->c,out->c,t.c,256);reduce(out);}
    pqc_secure_clear(&t,sizeof(t));return rc;
}
/* COMPASS rounds by a power-of-two shift with a nonzero bias, not by q. */
static void pack(uint8_t *out,poly *a,unsigned d)
{
    poly t;canonical(a);
    for(unsigned i=0;i<256;++i)t.c[i]=(int16_t)((a->c[i]-(a->c[i]!=0))>>d);
    fp16_poly_encode(out,t.c,256,12-d);pqc_secure_clear(&t,sizeof(t));
}
static void unpack(poly *a,const uint8_t *in,unsigned d)
{
    fp16_poly_decode(a->c,in,256,12-d);
    for(unsigned i=0;i<256;++i)a->c[i]=(int16_t)((a->c[i]<<d)+(1u<<(d-1)));
}
static int sample(poly *a,const uint8_t seed[32],uint8_t nonce)
{
    uint8_t input[33],bytes[192];memcpy(input,seed,32);input[32]=nonce;
    int rc=pseudoXOF(sizeof(bytes)*8,input,sizeof(input)*8,bytes);
    if(!rc)fp16_poly_cbd_contiguous(a->c,256,bytes,3);
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));return rc;
}
static int matrix(poly a[2][2],const uint8_t seed[32],int transpose)
{
    uint8_t input[34],bytes[8190];memcpy(input,seed,32);int rc=-1;
    for(unsigned i=0;i<2;++i)for(unsigned j=0;j<2;++j){
        input[32]=(uint8_t)(transpose?i:j);input[33]=(uint8_t)(transpose?j:i);
        /* XOF prefixes are length-independent. Usually 504 bytes suffice;
         * expand only if needed, with a bounded, whole-triple buffer. */
        size_t length=504;
        for(;;){
            if(pseudoXOF(length*8,input,sizeof(input)*8,bytes))goto done;
            if(fp16_poly_rej_uniform12(a[i][j].c,256,bytes,length,&field)==256)break;
            if(length==sizeof(bytes))goto done;
            length=length*2>sizeof(bytes)?sizeof(bytes):length*2;
        }
    }
    rc=0;
done:
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));return rc;
}
int pqc_compass_pke_keypair(uint8_t pk[672],uint8_t sk[768],const uint8_t seed[32])
{
    uint8_t expanded[64];poly a[2][2],s[2],t[2];int rc=-1;
    memcpy(expanded,seed,32);expanded[32]=2;
    if(pseudohash(512,expanded,33*8,expanded)||matrix(a,expanded,0))goto done;
    for(unsigned i=0;i<2;++i){if(sample(s+i,expanded+32,(uint8_t)i))goto done;transform(s+i,0);}
    for(unsigned i=0;i<2;++i){
        if(dot(t+i,a[i],s))goto done;
        transform(t+i,1);pack(pk+320*i,t+i,2);
        canonical(s+i);fp16_poly_encode(sk+384*i,s[i].c,256,12);
    }
    memcpy(pk+640,expanded,32);rc=0;
done:
    pqc_secure_clear(expanded,sizeof(expanded));pqc_secure_clear(a,sizeof(a));
    pqc_secure_clear(s,sizeof(s));pqc_secure_clear(t,sizeof(t));return rc;
}
int pqc_compass_pke_enc(uint8_t ct[768],const uint8_t msg[32],const uint8_t pk[672],const uint8_t coins[32])
{
    poly a[2][2],s[2],t[2],b[2],v;int rc=-1;
    if(matrix(a,pk+640,1))goto done;
    for(unsigned i=0;i<2;++i){
        unpack(t+i,pk+320*i,2);transform(t+i,0);
        if(sample(s+i,coins,(uint8_t)i))goto done;
        transform(s+i,0);
    }
    for(unsigned i=0;i<2;++i){if(dot(b+i,a[i],s))goto done;transform(b+i,1);pack(ct+320*i,b+i,2);}
    if(dot(&v,t,s))goto done;
    transform(&v,1);
    for(unsigned i=0;i<256;++i)v.c[i]+=(int16_t)(-((msg[i/8]>>(i%8))&1)&1664);
    pack(ct+640,&v,8);rc=0;
done:
    pqc_secure_clear(a,sizeof(a));pqc_secure_clear(s,sizeof(s));pqc_secure_clear(t,sizeof(t));
    pqc_secure_clear(b,sizeof(b));pqc_secure_clear(&v,sizeof(v));return rc;
}
int pqc_compass_pke_dec(uint8_t msg[32],const uint8_t ct[768],const uint8_t sk[768])
{
    poly b[2],s[2],v,mp;
    for(unsigned i=0;i<2;++i){unpack(b+i,ct+320*i,2);transform(b+i,0);fp16_poly_decode(s[i].c,sk+384*i,256,12);reduce(s+i);}
    unpack(&v,ct+640,8);int rc=dot(&mp,s,b);
    if(!rc){
        transform(&mp,1);fp16_poly_sub(mp.c,v.c,mp.c,256);canonical(&mp);memset(msg,0,32);
        for(unsigned i=0;i<256;++i)msg[i/8]|=(uint8_t)(((uint16_t)(mp.c[i]-832)<1664)<<(i%8));
    }
    pqc_secure_clear(b,sizeof(b));pqc_secure_clear(s,sizeof(s));pqc_secure_clear(&v,sizeof(v));pqc_secure_clear(&mp,sizeof(mp));return rc;
}
