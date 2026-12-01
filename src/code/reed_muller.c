/* RM(1,7) mapping and Hadamard decoding adapted from the pinned QUBE reference
 * submission; common dimensions, numeric word layout and argument contracts. */
#include "code/reed_muller.h"
#include "util/secure_clear.h"
#include <string.h>
static int dimensions(size_t symbols,unsigned repeat)
{return repeat>=1&&repeat<=255&&symbols<=SIZE_MAX/((size_t)repeat*16);}
int pqc_reed_muller_encode(uint64_t *out,const uint8_t *message,size_t symbols,unsigned repeat)
{
    if(!dimensions(symbols,repeat)||((!out||!message)&&symbols))return -1;
    uint32_t word[4];
    for(size_t i=0;i<symbols;++i){
        uint32_t m=message[i],base=0u-(m>>7);
        base^=(0u-((m>>0)&1))&UINT32_C(0xaaaaaaaa);base^=(0u-((m>>1)&1))&UINT32_C(0xcccccccc);
        base^=(0u-((m>>2)&1))&UINT32_C(0xf0f0f0f0);base^=(0u-((m>>3)&1))&UINT32_C(0xff00ff00);
        base^=(0u-((m>>4)&1))&UINT32_C(0xffff0000);word[0]=base;
        base^=0u-((m>>5)&1);word[1]=base;base^=0u-((m>>6)&1);word[3]=base;base^=0u-((m>>5)&1);word[2]=base;
        for(unsigned j=0;j<repeat;++j){size_t at=2*(i*repeat+j);out[at]=(uint64_t)word[0]|((uint64_t)word[1]<<32);out[at+1]=(uint64_t)word[2]|((uint64_t)word[3]<<32);}
    }
    pqc_secure_clear(word,sizeof word);return 0;
}
int pqc_reed_muller_decode(uint8_t *message,const uint64_t *in,size_t symbols,unsigned repeat)
{
    if(!dimensions(symbols,repeat)||((!in||!message)&&symbols))return -1;
    int32_t a[128],b[128];
    for(size_t symbol=0;symbol<symbols;++symbol){
        memset(a,0,sizeof a);
        for(unsigned copy=0;copy<repeat;++copy)for(unsigned bit=0;bit<128;++bit)a[bit]+=(int32_t)((in[2*(symbol*repeat+copy)+bit/64]>>(bit%64))&1);
        int32_t *source=a,*dest=b;
        for(unsigned pass=0;pass<7;++pass){for(unsigned j=0;j<64;++j){dest[j]=source[2*j]+source[2*j+1];dest[j+64]=source[2*j]-source[2*j+1];}int32_t *tmp=source;source=dest;dest=tmp;}
        source[0]-=(int32_t)(64*repeat);uint32_t best=0,position=0;int32_t peak=0;
        for(unsigned j=0;j<128;++j){uint32_t sign=0u-(uint32_t)(source[j]<0);uint32_t absolute=((uint32_t)source[j]^sign)-sign;uint32_t mask=0u-(uint32_t)(absolute>best);best=(best&~mask)|(absolute&mask);position=(position&~mask)|(j&mask);peak=(int32_t)(((uint32_t)peak&~mask)|((uint32_t)source[j]&mask));}
        message[symbol]=(uint8_t)(position|((uint32_t)(peak>0)<<7));
    }
    pqc_secure_clear(a,sizeof a);pqc_secure_clear(b,sizeof b);return 0;
}
