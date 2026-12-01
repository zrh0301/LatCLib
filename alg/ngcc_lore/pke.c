/* Lore-L1 SM3, NGCC kem-19; derived from frozen ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043. ICCS submission software carries
 * no warranty; no separate permissive candidate license was present.
 * Preserve the submitted matrix stream/refill layout and signed 16-bit parser.
 * L1 uses fourfold repetition, not the BCH decoder of the higher profiles. */
#include "internal.h"
#include "poly/ring257.h"
#include "poly/gf2x.h"
#include "poly/poly16.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>
typedef struct { int16_t q[512],t[512]; } pair;
static int16_t center(int32_t x)
{ x%=257;x+=(x>>31)&257;return (int16_t)(x-(257&~((x-129)>>31))); }
static unsigned canonical(int32_t x)
{ int32_t r=x%257;return (unsigned)(r+((r>>31)&257)); }
static int tagged(uint8_t *out,size_t n,uint8_t tag,const uint8_t *seed,size_t bytes)
{
    uint8_t input[35];
    if(bytes>34)return -1;
    input[0]=tag;memcpy(input+1,seed,bytes);
    int rc=pseudoXOF(n*8,input,(bytes+1)*8,out);
    pqc_secure_clear(input,sizeof(input));return rc;
}
static int sample(pair *s,uint16_t positions_out[102],int8_t values_out[102],const uint8_t seed[32])
{
    uint8_t input[33],bytes[332];uint16_t positions[512];size_t offset=0,index=0;
    memcpy(input,seed,32);input[32]=0;
    int rc=tagged(bytes,sizeof(bytes),0x12,input,33);
    if(rc)goto done;
    memset(s,0,sizeof(*s));for(unsigned i=0;i<512;++i)positions[i]=(uint16_t)i;
    unsigned remaining=512;const unsigned counts[4]={50,50,1,1};const int8_t values[4]={1,-1,2,-2};
    for(unsigned type=0;type<4;++type)for(unsigned j=0;j<counts[type];++j){
        uint32_t m;
        do{
            if(offset+2>sizeof(bytes)){rc=-1;goto done;}
            uint16_t v=(uint16_t)(bytes[offset]|((uint16_t)bytes[offset+1]<<8));offset+=2;
            m=(uint32_t)v*remaining;
        }while((uint16_t)m<remaining);
        unsigned choice=m>>16,position=positions[choice];
        positions[choice]=positions[--remaining];
        positions_out[index]=(uint16_t)position;values_out[index++]=values[type];
        s->q[position]=values[type];s->t[position]=values[type];
    }
done:
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(bytes,sizeof(bytes));pqc_secure_clear(positions,sizeof(positions));return rc;
}
static int matrix(pair *a,const uint8_t seed[32])
{
    uint8_t input[34],buf[840],prefix[8190];memcpy(input,seed,32);input[32]=input[33]=0;
    size_t used=840,count=0;int rc=-1;
    if(tagged(buf,sizeof(buf),0x11,input,34))goto done;
    size_t bytes=840;
    for(;;){
        for(size_t i=0;i+1<bytes&&count<512;i+=2){
            unsigned v=buf[i]|((unsigned)buf[i+1]<<8);
            if(v<65535){int32_t signed_v=v<32768?(int32_t)v:(int32_t)v-65536;a->q[count++]=center(signed_v);}
        }
        if(count==512)break;
        if(used+168>sizeof(prefix))goto done;
        if(tagged(prefix,used+168,0x11,input,34))goto done;
        memcpy(buf,prefix+used,168);used+=168;bytes=168;
    }
    /* The frozen implementation uses the last refill in buf[0:168], while
     * retaining the original tail. This byte mapping is part of its KAT. */
    for(unsigned i=0;i<512;++i)a->t[i]=buf[i]&1;
    rc=0;
done:
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(prefix,sizeof(prefix));return rc;
}
static int multiply(pair *out,const pair *a,const pair *b)
{
    uint64_t x[8]={0},y[8]={0},z[8],scratch[128];
    for(unsigned i=0;i<512;++i){x[i/64]|=(uint64_t)(a->t[i]&1)<<(i%64);y[i/64]|=(uint64_t)(b->t[i]&1)<<(i%64);}
    int rc=pqc_gf2x_mul_cyclic(z,x,y,512,scratch,128);
    if(!rc){pqc_q257_mul512(out->q,a->q,b->q);for(unsigned i=0;i<512;++i)out->t[i]=(int16_t)((z[i/64]>>(i%64))&1);}
    pqc_secure_clear(x,sizeof(x));pqc_secure_clear(y,sizeof(y));pqc_secure_clear(z,sizeof(z));pqc_secure_clear(scratch,sizeof(scratch));return rc;
}
static void round_t(pair *a)
{
    int16_t delta[512];for(unsigned i=0;i<512;++i)delta[i]=a->t[i]&1;
    pqc_q257_ntt512(delta);fp16_poly_add(a->q,a->q,delta,512);memset(a->t,0,sizeof(a->t));pqc_secure_clear(delta,sizeof(delta));
}
static size_t pack_q(uint8_t *out,const int16_t q[512])
{
    size_t bit=0;memset(out+512,0,64);
    for(unsigned i=0;i<512;++i){unsigned x=canonical(q[i]);out[i]=(uint8_t)(x<255?x:255);
        if(x>=255){out[512+bit/8]|=(uint8_t)((x-255)<<(bit%8));++bit;}}
    return 512+(bit+7)/8;
}
static size_t unpack_q(int16_t q[512],const uint8_t *in)
{
    size_t bit=0;for(unsigned i=0;i<512;++i){unsigned x=in[i];if(x==255){x+=(in[512+bit/8]>>(bit%8))&1;++bit;}q[i]=center((int32_t)x);}
    return 512+(bit+7)/8;
}
int pqc_lore_pke_keypair(uint8_t pk[610],uint8_t sk[1434],const uint8_t seed[32])
{
    uint8_t expanded[64];pair a,s,b;uint16_t positions[102];int8_t values[102];int rc=-1;
    if(tagged(expanded,64,0x12,seed,32)||matrix(&a,expanded)||sample(&s,positions,values,expanded+32))goto done;
    pqc_q257_ntt512(s.q);if(multiply(&b,&a,&s))goto done;round_t(&b);
    memset(pk,0,610);memcpy(pk,expanded,32);pack_q(pk+32,b.q);
    memset(sk,0,1434);sk[0]=102;
    for(unsigned i=0;i<102;++i){sk[2+2*i]=(uint8_t)positions[i];sk[3+2*i]=(uint8_t)(positions[i]>>8);sk[206+i]=(uint8_t)values[i];}
    pack_q(sk+308,s.q);rc=0;
done:
    pqc_secure_clear(expanded,sizeof(expanded));pqc_secure_clear(&a,sizeof(a));pqc_secure_clear(&s,sizeof(s));pqc_secure_clear(&b,sizeof(b));
    pqc_secure_clear(positions,sizeof(positions));pqc_secure_clear(values,sizeof(values));return rc;
}
int pqc_lore_pke_enc(uint8_t ct[706],const uint8_t msg[16],const uint8_t pk[610],const uint8_t coins[32])
{
    pair a,s,b,u,v;uint16_t positions[102];int8_t values[102];uint8_t input[33],noise[1024];int rc=-1;
    unpack_q(b.q,pk+32);memset(b.t,0,sizeof(b.t));
    if(matrix(&a,pk)||sample(&s,positions,values,coins))goto done;
    pqc_q257_ntt512(s.q);if(multiply(&u,&a,&s)||multiply(&v,&b,&s))goto done;round_t(&u);pqc_q257_invntt512(v.q);
    memcpy(input,coins,32);input[32]=1;if(tagged(noise,sizeof(noise),0x12,input,33))goto done;
    for(unsigned i=0;i<512;++i){
        unsigned m=(msg[i/32]>>((i/4)%8))&1u;
        unsigned q=canonical(v.q[i]+(noise[i]&1));
        int32_t t=(v.t[i]+(noise[i]&1)+(int)m)&1;
        unsigned compressed=((2*q+128)/257)&1;
        int16_t delta=center((int32_t)((compressed*257+1)/2)-(int32_t)q);
        v.q[i]=(int16_t)compressed;v.t[i]=(int16_t)((t+delta)&1);
    }
    memset(ct,0,706);size_t n=pack_q(ct,u.q);
    fp16_poly_encode(ct+n,v.q,512,1);fp16_poly_encode(ct+n+64,v.t,512,1);rc=0;
done:
    pqc_secure_clear(&a,sizeof(a));pqc_secure_clear(&s,sizeof(s));pqc_secure_clear(&b,sizeof(b));pqc_secure_clear(&u,sizeof(u));pqc_secure_clear(&v,sizeof(v));
    pqc_secure_clear(positions,sizeof(positions));pqc_secure_clear(values,sizeof(values));pqc_secure_clear(input,sizeof(input));pqc_secure_clear(noise,sizeof(noise));return rc;
}
int pqc_lore_pke_dec(uint8_t msg[16],const uint8_t ct[706],const uint8_t sk[1434])
{
    /* Reject malformed sparse metadata before any indexed access. */
    unsigned invalid=(sk[0]!=102)|(sk[1]!=0);
    uint16_t positions[102];
    for(unsigned i=0;i<102;++i){
        unsigned pos=sk[2+2*i]|((unsigned)sk[3+2*i]<<8);
        int val=(int8_t)sk[206+i];positions[i]=(uint16_t)pos;
        invalid|=(pos>=512)|!((val*val==1)|(val*val==4));
        for(unsigned j=0;j<i;++j)invalid|=(pos==positions[j]);
    }
    pqc_secure_clear(positions,sizeof(positions));
    if(invalid)return -1;
    pair u,s,product;int16_t vq[512],vt[512];size_t n=unpack_q(u.q,ct);memset(u.t,0,sizeof(u.t));
    unpack_q(s.q,sk+308);memset(s.t,0,sizeof(s.t));
    int rc=multiply(&product,&u,&s);if(rc)goto done;
    pqc_q257_invntt512(product.q);fp16_poly_decode(vq,ct+n,512,1);fp16_poly_decode(vt,ct+n+64,512,1);
    memset(msg,0,16);
    for(unsigned bit=0;bit<128;++bit){int32_t diff=0;
        for(unsigned k=0;k<4;++k){unsigned i=4*bit+k;int32_t q=center((vq[i]*257+1)/2-product.q[i]);
            int32_t value=q+257*((vt[i]-q)&1);value+=(value>>31)&514;
            int32_t d0=value;int32_t over=(257-d0)>>31;d0=(d0&~over)|((514-d0)&over);
            int32_t d1=value-257;int32_t sign=d1>>31;d1=(d1^sign)-sign;diff+=d1-d0;}
        msg[bit/8]|=(uint8_t)(((uint32_t)diff>>31)<<(bit%8));}
done:
    pqc_secure_clear(&u,sizeof(u));pqc_secure_clear(&s,sizeof(s));pqc_secure_clear(&product,sizeof(product));pqc_secure_clear(vq,sizeof(vq));pqc_secure_clear(vt,sizeof(vt));return rc;
}
