#include "code/reed_muller.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"RM line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=53;
static uint64_t next(void){state=state*1664525u+1013904223u;uint64_t a=state;state=state*1664525u+1013904223u;return (a<<32)|state;}
static unsigned bit(unsigned m,unsigned at)
{unsigned p=m&at&127;p^=p>>4;p^=p>>2;p^=p>>1;return (p&1)^(m>>7);}
static unsigned nearest(const uint64_t *in,unsigned repeat)
{unsigned best=UINT32_MAX,result=0;for(unsigned rank=0;rank<256;++rank){unsigned m=(rank/2)|((rank%2)<<7),distance=0;for(unsigned copy=0;copy<repeat;++copy)for(unsigned j=0;j<128;++j)distance+=bit(m,j)^((in[2*copy+j/64]>>(j%64))&1);if(distance<best){best=distance;result=m;}}return result;}
int main(void)
{
    uint64_t encoded[510],old[510];uint8_t m,got;
    static const unsigned repeats[]={1,3,5,255};
    for(unsigned k=0;k<4;++k)for(unsigned label=0;label<256;++label){unsigned r=repeats[k];m=(uint8_t)label;CHECK(!pqc_reed_muller_encode(encoded,&m,1,r));
        for(unsigned copy=0;copy<r;++copy)for(unsigned j=0;j<128;++j)CHECK(((encoded[2*copy+j/64]>>(j%64))&1)==bit(m,j));
        CHECK(!pqc_reed_muller_decode(&got,encoded,1,r));CHECK(got==m);
    }
    for(unsigned r=1;r<=5;++r)for(unsigned trial=0;trial<32;++trial){for(unsigned j=0;j<2*r;++j)encoded[j]=next();CHECK(!pqc_reed_muller_decode(&got,encoded,1,r));CHECK(got==nearest(encoded,r));}
    memset(encoded,0xa5,sizeof encoded);memcpy(old,encoded,sizeof old);got=0xa5;
    CHECK(pqc_reed_muller_encode(encoded,&m,1,0));CHECK(pqc_reed_muller_encode(encoded,&m,1,256));CHECK(pqc_reed_muller_encode(encoded,&m,SIZE_MAX,3));CHECK(pqc_reed_muller_encode(encoded,NULL,1,3));CHECK(!memcmp(old,encoded,sizeof old));
    CHECK(pqc_reed_muller_decode(&got,NULL,1,3));CHECK(pqc_reed_muller_decode(&got,encoded,SIZE_MAX,3));CHECK(got==0xa5);
    CHECK(!pqc_reed_muller_encode(NULL,NULL,0,3));CHECK(!pqc_reed_muller_decode(NULL,NULL,0,3));
    puts("RM(1,7): all labels at repeats1/3/5/255, 160 independent nearest-codeword cases and size guards passed");return 0;
}
