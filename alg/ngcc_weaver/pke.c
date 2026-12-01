/* WeaverKEM-128-fixed: explicit domain-separated lifting profile andhalfq1664.
 * Derived from pinned12facd9ffd2909f546b04cef427d425f5d615043/kem-39.
 * ICCS submission support has no-warranty notices; no separate permissive
 * candidate license inferred. Independent corrected baseline remains external. */
#include "internal.h"
#include "poly/poly16.h"
#include "poly/ntt16.h"
#include "util/bits.h"
#include "util/secure_clear.h"
#include <string.h>
typedef struct{int16_t c[128];}poly;
static const fp16_ctx field={3329,62209,9,1353};
static void canonical(poly*p){fp16_poly_barrett(p->c,128,&field);fp16_poly_caddq(p->c,128,&field);}
static void forward(poly*p){fp16_poly_barrett(p->c,128,&field);pqc_ntt128(p->c);}
static void inverse(poly*p){fp16_poly_barrett(p->c,128,&field);pqc_invntt128(p->c);fp16_poly_tomont(p->c,128,&field);}
static void accumulate(poly*out,const poly*a,const poly*b)
{
    for(unsigned i=0;i<128;++i){
        int16_t product=fp16_montgomery_reduce((int32_t)a->c[i]*b->c[i],&field);
        out->c[i]=fp16_barrett_reduce((int16_t)(out->c[i]+product),&field);
    }
}
static int noise(poly*p,const uint8_t seed[32],unsigned nonce,unsigned eta)
{
    uint8_t input[33],bytes[96];memcpy(input,seed,32);input[32]=(uint8_t)nonce;
    int rc=pqc_weaver_xof(bytes,32*eta,input,33);
    if(!rc)fp16_poly_cbd_contiguous(p->c,128,bytes,eta);
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));return rc;
}
static int matrix_product(uint8_t out[720],const uint8_t seed[32],const poly s[5],int transpose)
{
    uint8_t input[34],bytes[168];poly a,sum;pqc_ngcc_xof x={0};int rc=-1;memcpy(input,seed,32);
    for(unsigned row=0;row<5;++row){
        memset(&sum,0,sizeof(sum));
        for(unsigned col=0;col<5;++col){
            input[32]=(uint8_t)(transpose?row:col);input[33]=(uint8_t)(transpose?col:row);
            if(pqc_ngcc_xof_init(&x,input,34))goto cleanup;
            size_t n=0;
            for(unsigned block=0;block<48&&n<128;++block){
                if(pqc_ngcc_xof_bytes(&x,bytes,168))goto cleanup;
                n+=fp16_poly_rej_uniform12(a.c+n,128-n,bytes,168,&field);
            }
            pqc_ngcc_xof_clear(&x);if(n!=128)goto cleanup;accumulate(&sum,&a,s+col);
        }
        inverse(&sum);canonical(&sum);fp16_poly_compress(out+144*row,sum.c,128,9,&field);
    }
    rc=0;
cleanup:
    pqc_ngcc_xof_clear(&x);pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));
    pqc_secure_clear(&a,sizeof(a));pqc_secure_clear(&sum,sizeof(sum));return rc;
}
int pqc_weaver_lift(int16_t out[128],const int16_t buckets[128],const uint8_t lift_seed[32],unsigned first_index)
{
    if(!out||!buckets||!lift_seed||first_index>512||first_index%128)return -1;
    unsigned invalid=0;for(unsigned i=0;i<128;++i)invalid|=(unsigned)(buckets[i]<0||buckets[i]>=512);
    if(invalid)return -1;
    int16_t result[128];uint8_t input[37],bytes[96];int rc=-1;unsigned exhausted=0;
    memcpy(input,lift_seed,32);input[32]=0x4c;
    for(unsigned i=0;i<128;++i){
        unsigned counter=first_index+i;for(unsigned b=0;b<4;++b)input[33+b]=(uint8_t)(counter>>(8*b));
        if(pqc_weaver_xof(bytes,96,input,37))goto cleanup;
        int y=buckets[i];int lo=(3329*(2*y+1023)+1023)/1024-3329;
        int hi=(3329*(2*y+1)+1023)/1024;unsigned size=(unsigned)(hi-lo),selected=0,found=0;
        for(unsigned candidate=0;candidate<256;++candidate){
            unsigned value=pqc_load_bits_le(bytes,3*candidate,3),take=(value<size)&(1-found),mask=0u-take;
            selected=(selected&~mask)|(value&mask);found|=take;
        }
        exhausted|=1-found;int value=lo+(int)selected;value+=3329*(value<0);result[i]=(int16_t)value;
    }
    if(exhausted)goto cleanup;
    memcpy(out,result,sizeof(result));rc=0;
cleanup:
    pqc_secure_clear(result,sizeof(result));pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));return rc;
}
int pqc_weaver_pke_keypair(uint8_t pk[752],uint8_t sk[960],const uint8_t seed[32])
{
    uint8_t expanded[64];poly s[5];int rc=-1;
    if(pqc_weaver_xof(expanded,64,seed,32))goto cleanup;
    for(unsigned i=0;i<5;++i){if(noise(s+i,expanded+32,i,3))goto cleanup;forward(s+i);}
    if(matrix_product(pk,expanded,s,0))goto cleanup;
    for(unsigned i=0;i<5;++i){canonical(s+i);fp16_poly_encode(sk+192*i,s[i].c,128,12);}
    memcpy(pk+720,expanded,32);rc=0;
cleanup:
    pqc_secure_clear(expanded,sizeof(expanded));pqc_secure_clear(s,sizeof(s));return rc;
}
int pqc_weaver_pke_enc(uint8_t ct[816],const uint8_t msg[16],const uint8_t pk[752],const uint8_t coins[32])
{
    uint8_t outer[33],lift_seed[32];poly s[5],lift,buckets,v={{0}},code;int rc=-1;
    memcpy(outer,coins,32);outer[32]=0;
    if(pqc_weaver_xof(lift_seed,32,outer,33))goto cleanup;
    for(unsigned i=0;i<5;++i){
        if(noise(s+i,coins,i+1,2))goto cleanup;
        forward(s+i);
        fp16_poly_decode(buckets.c,pk+144*i,128,9);
        if(pqc_weaver_lift(lift.c,buckets.c,lift_seed,128*i))goto cleanup;
        forward(&lift);accumulate(&v,&lift,s+i);
    }
    if(matrix_product(ct,pk+720,s,1)||pqc_weaver_encode(code.c,msg))goto cleanup;
    inverse(&v);fp16_poly_add(v.c,v.c,code.c,128);canonical(&v);fp16_poly_compress(ct+720,v.c,128,6,&field);rc=0;
cleanup:
    pqc_secure_clear(outer,sizeof(outer));pqc_secure_clear(lift_seed,sizeof(lift_seed));pqc_secure_clear(s,sizeof(s));
    pqc_secure_clear(&lift,sizeof(lift));pqc_secure_clear(&buckets,sizeof(buckets));pqc_secure_clear(&v,sizeof(v));pqc_secure_clear(&code,sizeof(code));return rc;
}
int pqc_weaver_pke_dec(uint8_t msg[16],const uint8_t ct[816],const uint8_t sk[960])
{
    poly s,b,v,inner={{0}};
    for(unsigned i=0;i<5;++i){
        fp16_poly_decode(s.c,sk+192*i,128,12);fp16_poly_barrett(s.c,128,&field);
        fp16_poly_decompress(b.c,ct+144*i,128,9,&field);forward(&b);accumulate(&inner,&s,&b);
    }
    inverse(&inner);fp16_poly_decompress(v.c,ct+720,128,6,&field);fp16_poly_sub(v.c,v.c,inner.c,128);canonical(&v);
    int rc=pqc_weaver_decode(msg,v.c);pqc_secure_clear(&s,sizeof(s));pqc_secure_clear(&b,sizeof(b));
    pqc_secure_clear(&v,sizeof(v));pqc_secure_clear(&inner,sizeof(inner));return rc;
}
