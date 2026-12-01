/* MORNING-Scabbard128-fixed. Pinned submission 12facd9ffd2909f546b04cef427d425f5d615043.
 * Corrects 14-bit matrix unpacking, encryption rounding and Minal q/mask
 * confusion. Preserves submitted message nibble order and zero midpoint ties.
 * Independent minimally corrected reference vectors live outside the repo. */
#include "internal.h"
#include "poly/pow2.h"
#include "poly/poly16.h"
#include "util/bits.h"
#include "util/secure_clear.h"
#include <string.h>

static void pack(uint8_t *out,const uint16_t *in,unsigned bits)
{
    memset(out,0,8*bits);
    for(unsigned i=0;i<64;++i)pqc_store_bits_le(out,i*bits,in[i],bits);
}
static void unpack(uint16_t *out,const uint8_t *in,unsigned bits)
{for(unsigned i=0;i<64;++i)out[i]=(uint16_t)pqc_load_bits_le(in,i*bits,bits);}

static int noise(uint16_t s[9][64],const uint8_t seed[16])
{
    uint8_t input[17],bytes[32];int16_t coeffs[64];int rc=-1;
    memcpy(input,seed,16);
    for(unsigned i=0;i<9;++i){
        input[16]=(uint8_t)i;
        if(pqc_scabbard_xof(bytes,32,input,17))goto cleanup;
        fp16_poly_cbd(coeffs,64,bytes,2);
        for(unsigned j=0;j<64;++j)s[i][j]=(uint16_t)coeffs[j];
    }
    rc=0;
cleanup:
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));
    pqc_secure_clear(coeffs,sizeof(coeffs));return rc;
}

/* Stream one matrix polynomial at a time; no complete matrix workspace. */
static int matrix_product(uint8_t out[720],const uint8_t seed[16],const uint16_t s[9][64],int transpose)
{
    uint8_t input[18],bytes[112];uint16_t a[64],product[64],sum[64];
    uint16_t workspace[PQC_POLY64_POW2_WORKSPACE_WORDS];int rc=-1;
    memcpy(input,seed,16);
    for(unsigned i=0;i<9;++i){
        memset(sum,0,sizeof(sum));
        for(unsigned j=0;j<9;++j){
            input[16]=(uint8_t)(transpose?j:i);input[17]=(uint8_t)(transpose?i:j);
            if(pqc_scabbard_xof(bytes,112,input,18))goto cleanup;
            unpack(a,bytes,14);
            if(pqc_poly64_mul_negacyclic_pow2(product,a,s[j],14,workspace,PQC_POLY64_POW2_WORKSPACE_WORDS))goto cleanup;
            for(unsigned k=0;k<64;++k)sum[k]=(uint16_t)(sum[k]+product[k]);
        }
        for(unsigned k=0;k<64;++k)sum[k]=(uint16_t)(((sum[k]+8u)&16383u)>>4);
        pack(out+80*i,sum,10);
    }
    rc=0;
cleanup:
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));
    pqc_secure_clear(a,sizeof(a));pqc_secure_clear(product,sizeof(product));
    pqc_secure_clear(sum,sizeof(sum));pqc_secure_clear(workspace,sizeof(workspace));return rc;
}
static int inner(uint16_t out[64],const uint8_t packed[720],const uint16_t s[9][64])
{
    uint16_t a[64],product[64],workspace[PQC_POLY64_POW2_WORKSPACE_WORDS];int rc=-1;
    memset(out,0,128);
    for(unsigned i=0;i<9;++i){
        unpack(a,packed+80*i,10);
        if(pqc_poly64_mul_negacyclic_pow2(product,a,s[i],10,workspace,PQC_POLY64_POW2_WORKSPACE_WORDS))goto cleanup;
        for(unsigned j=0;j<64;++j)out[j]=(uint16_t)((out[j]+product[j])&1023u);
    }
    rc=0;
cleanup:
    pqc_secure_clear(a,sizeof(a));pqc_secure_clear(product,sizeof(product));
    pqc_secure_clear(workspace,sizeof(workspace));return rc;
}

static uint32_t distance(uint32_t x,uint32_t y,unsigned bits)
{
    uint32_t q=1u<<bits,d=(x-y)&(q-1),mask=0u-(uint32_t)(d>q/2);
    return ((q-d)&mask)|(d&~mask);
}
/* Two-stage nearest-codeword decoding; fixed public loops, no table indexed
 * by the secret result. Exact nearest-coset midpoints choose zero. */
static uint8_t decode_pair(uint16_t x,uint16_t y)
{
    uint32_t best=0,score=UINT32_MAX,cx=0,cy=0;
    for(uint32_t k=0;k<4;++k){
        uint32_t a=(k>>1)*4096+(k&1)*1030,b=(k&1)*4096+(k>>1)*1030;
        uint32_t dx=distance(x,a,13),dy=distance(y,b,13),s=dx*dx+dy*dy;
        uint32_t mask=0u-(uint32_t)(s<score);
        score=(score&~mask)|(s&mask);best=(best&~mask)|(k&mask);
        cx=(cx&~mask)|(a&mask);cy=(cy&~mask)|(b&mask);
    }
    best|=(uint32_t)(distance(x,cx+8192,14)<distance(x,cx,14))<<3;
    best|=(uint32_t)(distance(y,cy+8192,14)<distance(y,cy,14))<<2;
    return (uint8_t)best;
}
void pqc_scabbard_encode(uint16_t out[64],const uint8_t m[16])
{
    for(unsigned i=0;i<32;++i){
        uint32_t k=(m[i/2]>>(4*(i&1)))&15u;
        out[i]=(uint16_t)(((k>>3)&1)*8192+((k>>1)&1)*4096+(k&1)*1030);
        out[i+32]=(uint16_t)(((k>>2)&1)*8192+(k&1)*4096+((k>>1)&1)*1030);
    }
}
void pqc_scabbard_decode(uint8_t m[16],const uint16_t in[64])
{
    memset(m,0,16);
    for(unsigned i=0;i<32;++i)m[i/2]|=(uint8_t)(decode_pair(in[i],in[i+32])<<(4*(i&1)));
}

int pqc_scabbard_pke_keypair(uint8_t *pk,uint8_t *sk,pqc_ngcc_rng *rng)
{
    uint8_t seed[16],public_seed[16],secret_seed[16];uint16_t s[9][64];int rc=-1;
    if(pqc_ngcc_rng_bytes(rng,seed,16)||pqc_scabbard_xof(public_seed,16,seed,16)||
       pqc_ngcc_rng_bytes(rng,secret_seed,16)||noise(s,secret_seed)||matrix_product(pk,public_seed,s,1))goto cleanup;
    for(unsigned i=0;i<9;++i)pack(sk+32*i,s[i],4);
    memcpy(pk+720,public_seed,16);rc=0;
cleanup:
    pqc_secure_clear(seed,sizeof(seed));pqc_secure_clear(public_seed,sizeof(public_seed));
    pqc_secure_clear(secret_seed,sizeof(secret_seed));pqc_secure_clear(s,sizeof(s));return rc;
}
int pqc_scabbard_pke_enc(uint8_t *ct,const uint8_t *m,const uint8_t *pk,const uint8_t *coins)
{
    uint16_t s[9][64],v[64],code[64];int rc=-1;
    if(noise(s,coins)||matrix_product(ct,pk+720,s,0)||inner(v,pk,s))goto cleanup;
    pqc_scabbard_encode(code,m);
    for(unsigned i=0;i<64;++i)v[i]=(uint16_t)((((uint32_t)v[i]*16-code[i])&16383u)>>9);
    pack(ct+720,v,5);rc=0;
cleanup:
    pqc_secure_clear(s,sizeof(s));pqc_secure_clear(v,sizeof(v));pqc_secure_clear(code,sizeof(code));return rc;
}
int pqc_scabbard_pke_dec(uint8_t *m,const uint8_t *ct,const uint8_t *sk)
{
    uint16_t s[9][64],v[64],code[64];int rc=-1;
    for(unsigned i=0;i<9;++i){
        unpack(s[i],sk+32*i,4);
        for(unsigned j=0;j<64;++j)s[i][j]=(uint16_t)(((s[i][j]^8u)-8u)&1023u);
    }
    if(inner(v,ct,s))goto cleanup;
    unpack(code,ct+720,5);
    for(unsigned i=0;i<64;++i)v[i]=(uint16_t)(((uint32_t)v[i]*16-(uint32_t)code[i]*512)&16383u);
    pqc_scabbard_decode(m,v);rc=0;
cleanup:
    pqc_secure_clear(s,sizeof(s));pqc_secure_clear(v,sizeof(v));pqc_secure_clear(code,sizeof(code));return rc;
}
