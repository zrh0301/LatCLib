#include "../../alg/ngcc_oaep/internal.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"OAEP codec line %d\n",__LINE__);return 1;}}while(0)
static uint32_t rstate=41;
static uint8_t random_byte(void){rstate=1664525*rstate+1013904223;return (uint8_t)(rstate>>24);}
static unsigned bit(const uint8_t *p,unsigned at){return (p[at/8]>>(at%8))&1U;}
static void put13(uint8_t out[1053],unsigned slot,unsigned value)
{for(unsigned b=0;b<13;++b){unsigned at=13*slot+b;out[at/8]=(uint8_t)((out[at/8]&~(1U<<(at%8)))|(((value>>b)&1U)<<(at%8)));}}
static void original_sampler_oracle(int16_t out[648],const uint8_t *bytes)
{
    for(unsigned group=0;group<2;++group)for(unsigned j=0;j<8;++j)for(unsigned k=0;k<2;++k)for(unsigned l=0;l<16;++l){unsigned at=256*group+32*j+16*k+l;out[256*group+16*l+2*j+k]=(int16_t)((int)bit(bytes,at)-(int)bit(bytes,648+at));}
    for(unsigned j=0;j<4;++j)for(unsigned k=0;k<2;++k)for(unsigned l=0;l<16;++l){unsigned at=512+32*j+16*k+l;out[512+8*l+2*j+k]=(int16_t)((int)bit(bytes,at)-(int)bit(bytes,648+at));}
    for(unsigned i=640;i<648;++i)out[i]=(int16_t)((int)bit(bytes,i)-(int)bit(bytes,648+i));
}
int main(void)
{
    uint8_t encoded[1053],expected[1053],random[162],shorts[162];int16_t in[648],got[648],sampled[648],want[648];
    for(unsigned trial=0;trial<128;++trial){memset(expected,0,sizeof expected);for(unsigned i=0;i<648;++i){in[i]=(int16_t)(((unsigned)random_byte()*256+random_byte())%7129);put13(expected,i,(unsigned)in[i]);}
        pqc_oaep_encode(encoded,in);CHECK(!memcmp(encoded,expected,1053));CHECK(!pqc_oaep_decode(got,encoded));CHECK(!memcmp(in,got,sizeof in));
        for(unsigned i=0;i<162;++i)random[i]=random_byte();
        original_sampler_oracle(want,random);pqc_oaep_sample(sampled,random);CHECK(!memcmp(sampled,want,sizeof want));CHECK(!pqc_oaep_sotp_check(sampled,random));
        pqc_oaep_short(shorts,sampled);for(unsigned i=0;i<648;++i)CHECK(((shorts[i/4]>>(2*(i%4)))&3U)==(unsigned)(sampled[i]+1));
        sampled[trial%648]=2;CHECK(pqc_oaep_sotp_check(sampled,random));}
    for(unsigned slot=0;slot<648;++slot)for(unsigned v=7129;v<=8191;v+=1062){memset(encoded,0,1053);put13(encoded,slot,v);memset(got,0xa5,sizeof got);CHECK(pqc_oaep_decode(got,encoded));for(unsigned i=0;i<648;++i)CHECK((uint16_t)got[i]==0xa5a5);}
    for(unsigned value=0;value<8192;++value){memset(encoded,0,1053);put13(encoded,0,value);int rc=pqc_oaep_decode(got,encoded);CHECK((rc==0)==(value<7129));if(!rc)CHECK((unsigned)got[0]==value);}
    puts("OAEP codec:128 independent serialization/sampler/SOTP cases,1296 noncanonical slots,8192 range values passed");return 0;
}
