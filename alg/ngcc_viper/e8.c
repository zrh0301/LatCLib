/* Viper-128's submitted lexicographic E8 labelling, b=1.
 * Exactly 256 labels: common digit parity p, and eight high digit bits
 * of even total parity. No mutable table, secret index or early exit. */
#include <stdint.h>
#include <string.h>
#include "util/secure_clear.h"
static int32_t centered(uint16_t x)
{ uint32_t y=x&4095;return (int32_t)y-(int32_t)(y>>11)*4096; }
static void unrank(uint8_t d[8],unsigned label)
{
    d[0]=(uint8_t)((label>>6)&3);unsigned p=d[0]&1,parity=d[0]>>1;
    for(unsigned j=1;j<7;++j){unsigned bit=(label>>(6-j))&1;d[j]=(uint8_t)(p+2*bit);parity^=bit;}
    d[7]=(uint8_t)(p+2*parity);
}
static unsigned rank(const unsigned d[8])
{
    unsigned p=d[0]&1,invalid=0,sum=0,label=d[0]<<6;
    for(unsigned j=0;j<8;++j){invalid|=d[j]>>2;invalid|=(d[j]&1)^p;sum+=d[j];}
    for(unsigned j=1;j<7;++j)label|=(d[j]>>1)<<(6-j);
    invalid|=sum&3;return label&-(unsigned)(invalid==0);
}
uint16_t pqc_viper_e8_label_to_coeff(unsigned label,unsigned coord)
{ uint8_t d[8];unrank(d,label);uint16_t out=(uint16_t)(d[coord&7]*1024);pqc_secure_clear(d,sizeof d);return out; }
unsigned pqc_viper_e8_coeffs_to_label(const uint16_t c[8])
{
    unsigned d[8];for(unsigned j=0;j<8;++j)d[j]=(unsigned)((centered(c[j])+512)>>10)&3;
    unsigned out=rank(d);pqc_secure_clear(d,sizeof d);return out;
}
static uint64_t candidate(int32_t out[8],const int32_t c[8],unsigned half)
{
    int32_t z[8];unsigned sum=0,best_i=0;int32_t best_delta=1;uint32_t best=UINT32_MAX;
    for(unsigned j=0;j<8;++j){z[j]=(c[j]-(int32_t)half*1024+1023)>>11;sum+=(unsigned)z[j];}
    for(unsigned j=0;j<8;++j){
        int32_t diff=c[j]-(2*z[j]+(int32_t)half)*1024;
        uint32_t plus=(uint32_t)(4194304-4096*diff),minus=(uint32_t)(4194304+4096*diff);
        uint32_t mask=-(uint32_t)(plus<best);
        best=(best&~mask)|(plus&mask);best_i=(best_i&~mask)|(j&mask);
        best_delta=(int32_t)(((uint32_t)best_delta&~mask)|(1u&mask));
        mask=-(uint32_t)(minus<best);
        best=(best&~mask)|(minus&mask);best_i=(best_i&~mask)|(j&mask);
        best_delta=(int32_t)(((uint32_t)best_delta&~mask)|(UINT32_MAX&mask));
    }
    uint64_t distance=0;
    for(unsigned j=0;j<8;++j){
        z[j]+=best_delta*(int32_t)((sum&1)&(j==best_i));out[j]=2*z[j]+(int32_t)half;
        int64_t diff=(int64_t)c[j]-(int64_t)out[j]*1024;distance+=(uint64_t)(diff*diff);
    }
    pqc_secure_clear(z,sizeof z);return distance;
}
void pqc_viper_e8_encode(uint16_t out[256],const uint8_t message[16])
{
    memset(out,0,256*sizeof(*out));
    for(unsigned block=0;block<16;++block){uint8_t d[8];unrank(d,message[block]);for(unsigned j=0;j<8;++j)out[8*block+j]=(uint16_t)(d[j]*1024);pqc_secure_clear(d,sizeof d);}
}
void pqc_viper_e8_decode(uint8_t message[16],const uint16_t in[256])
{
    for(unsigned block=0;block<16;++block){
        int32_t c[8],d0[8],d1[8];unsigned d[8];
        for(unsigned j=0;j<8;++j)c[j]=centered(in[8*block+j]);
        uint64_t a=candidate(d0,c,0),b=candidate(d1,c,1);uint32_t mask=-(uint32_t)(b<a);
        for(unsigned j=0;j<8;++j)d[j]=(((uint32_t)d0[j]&~mask)|((uint32_t)d1[j]&mask))&3;
        message[block]=(uint8_t)rank(d);
        pqc_secure_clear(c,sizeof c);pqc_secure_clear(d0,sizeof d0);pqc_secure_clear(d1,sizeof d1);pqc_secure_clear(d,sizeof d);
    }
}
