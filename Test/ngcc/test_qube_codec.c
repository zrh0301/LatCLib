#include "../../alg/ngcc_qube/internal.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"QUBE codec line %d\n",__LINE__);return 1;}}while(0)
static uint8_t multiply(uint8_t a,uint8_t b)
{unsigned x=a,v=0;for(unsigned i=0;i<8;++i){if(b&(1U<<i))v^=x;x<<=1;if(x&256)x^=0x11d;}return (uint8_t)v;}
static void independent_encode(uint8_t out[34],const uint8_t message[16])
{
    uint8_t generator[19]={1},power=1;unsigned degree=0;
    for(unsigned i=1;i<=18;++i){power=multiply(power,2);generator[degree+1]=generator[degree];for(unsigned j=degree;j>0;--j)generator[j]=generator[j-1]^multiply(generator[j],power);generator[0]=multiply(generator[0],power);++degree;}
    uint8_t div[34]={0};memcpy(div+18,message,16);
    for(unsigned i=34;i-->18;){uint8_t leading=div[i];for(unsigned j=0;j<19;++j)div[i-18+j]^=multiply(leading,generator[j]);}
    memcpy(out,div,18);memcpy(out+18,message,16);
}
int main(void)
{
    uint8_t m[16],got[16],code[34],expected[34],bad[34];uint64_t rm[204];unsigned checked=0;
    for(unsigned trial=0;trial<64;++trial){for(unsigned i=0;i<16;++i)m[i]=(uint8_t)(trial*37+i*13);
        independent_encode(expected,m);pqc_qube_rs_encode(code,m);CHECK(!memcmp(code,expected,34));
        CHECK(!pqc_qube_code_encode(rm,m));CHECK(!pqc_qube_code_decode(got,rm));CHECK(!memcmp(got,m,16));
        for(unsigned start=0;start<34;++start)for(unsigned count=0;count<=9;++count){memcpy(bad,code,34);for(unsigned e=0;e<count;++e)bad[(start+7*e)%34]^=(uint8_t)(1+((trial+e*19)%255));CHECK(!pqc_qube_rs_decode(got,bad));CHECK(!memcmp(got,m,16));++checked;}}
    printf("QUBE codec: 64 independent RS polynomial divisions/full-code roundtrips and %u RS correction boundary cases passed\n",checked);return 0;
}
