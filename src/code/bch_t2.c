#include "code/bch_t2.h"
#include "util/secure_clear.h"
#include <string.h>
static int params(size_t bytes,unsigned m)
{return (m==5&&bytes>=1&&bytes<=2)||(m==7&&bytes>=1&&bytes<=14);}
static uint16_t mul(uint16_t a,uint16_t b,unsigned m)
{
    uint16_t r=0,polynomial=(uint16_t)(m==5?0x25:0x89);
    for(unsigned i=0;i<m;++i){
        r^=a&(uint16_t)-(int)(b&1);b>>=1;
        a=(uint16_t)((a<<1)^(polynomial&(uint16_t)-(int)(a>>(m-1))));
    }
    return r;
}
static uint16_t inverse(uint16_t a,unsigned m)
{
    uint16_t r=a;
    for(unsigned i=1;i<m-1;++i)r=mul(mul(r,r,m),a,m);
    return mul(r,r,m);
}
static void syndromes(uint16_t out[2],const uint8_t *codeword,size_t bits,unsigned m)
{
    uint16_t s1=0,s3=0;
    for(size_t i=0;i<bits;++i){
        uint16_t bit=(uint16_t)((codeword[i/8]>>(7-(i&7)))&1);
        s1=mul(s1,2,m)^bit;s3=mul(s3,8,m)^bit;
    }
    out[0]=s1;out[1]=s3;
}
int pqc_bch_t2_encode(uint8_t parity[2],const uint8_t *data,size_t bytes,unsigned m)
{
    if(!parity||!data||!params(bytes,m))return -1;
    unsigned degree=2*m;uint16_t state=0,mask=(uint16_t)((1u<<degree)-1),g=(uint16_t)(m==5?0x369:0x377);
    for(size_t i=0;i<8*bytes;++i){
        unsigned feedback=(state>>(degree-1))^((data[i/8]>>(7-(i&7)))&1u);
        state=(uint16_t)(((state<<1)&mask)^(g&(uint16_t)-(int)feedback));
    }
    uint16_t aligned=(uint16_t)(state<<(16-degree));parity[0]=(uint8_t)(aligned>>8);parity[1]=(uint8_t)aligned;return 0;
}
int pqc_bch_t2_decode(uint8_t *out,const uint8_t *codeword,size_t bytes,unsigned m)
{
    if(!out||!codeword||!params(bytes,m))return -1;
    uint8_t corrected[16];uint16_t syn[2],check[2];size_t bits=bytes*8+2*m;
    memcpy(corrected,codeword,bytes+2);syndromes(syn,codeword,bits,m);
    uint16_t sigma2=mul((uint16_t)(syn[1]^mul(mul(syn[0],syn[0],m),syn[0],m)),inverse(syn[0],m),m);
    uint16_t a=1;for(size_t i=0;i<bits-1;++i)a=mul(a,2,m);
    uint16_t inverse_alpha=(uint16_t)(m==5?0x12:0x44);unsigned count=0;
    for(size_t i=0;i<bits;++i){
        uint16_t evaluation=(uint16_t)(mul(a,a,m)^mul(syn[0],a,m)^sigma2);
        unsigned root=(evaluation==0);count+=root;
        corrected[i/8]^=(uint8_t)(root<<(7-(i&7)));a=mul(a,inverse_alpha,m);
    }
    syndromes(check,corrected,bits,m);
    unsigned good=(count<=2)&(check[0]==0)&(check[1]==0);uint8_t mask=(uint8_t)-(int)good;
    for(size_t i=0;i<bytes;++i)out[i]=(corrected[i]&mask)|(codeword[i]&~mask);
    pqc_secure_clear(corrected,sizeof(corrected));pqc_secure_clear(syn,sizeof(syn));pqc_secure_clear(check,sizeof(check));
    return (int)(1-good);
}
