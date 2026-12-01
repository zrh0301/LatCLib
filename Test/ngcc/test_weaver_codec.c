#include "../../alg/ngcc_weaver/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
static unsigned parity(const uint8_t*data,unsigned bytes,unsigned m)
{
    uint8_t bits[128]={0};unsigned r=2*m,g=m==5?0x769:0x4377;
    for(unsigned i=0;i<8*bytes;++i)bits[i]=(data[i/8]>>(7-(i&7)))&1;
    for(unsigned i=0;i<8*bytes;++i)if(bits[i])for(unsigned j=0;j<=r;++j)bits[i+j]^=(g>>(r-j))&1;
    unsigned result=0;for(unsigned i=0;i<r;++i)result=2*result+bits[8*bytes+i];return result<<(16-r);
}
static void encode(int16_t*out,const uint8_t*high,const uint8_t*low)
{for(unsigned i=0;i<128;++i)out[i]=(int16_t)(1664*((high[i/8]>>(7-(i&7)))&1)+832*((low[(i%32)/8]>>(7-(i&7)))&1));}
static void flip(uint8_t*data,unsigned i){data[i/8]^=(uint8_t)(1u<<(7-(i&7)));}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Weaver codec line%d trial%u\n",__LINE__,trial);return 1;}}while(0)
int main(void)
{
    unsigned trial;uint32_t random=1;uint8_t msg[16],got[16],high[16],low[4],seed[32],domain[37],bytes[96];
    int16_t code[128],expected[128],buckets[128],lifted[128];
    for(trial=0;trial<1024;++trial){
        for(unsigned i=0;i<16;++i){random=random*1664525u+1013904223u;msg[i]=(uint8_t)(random>>24);}
        memcpy(high,msg,14);unsigned p=parity(msg,14,7);high[14]=(uint8_t)(p>>8);high[15]=(uint8_t)p;
        memcpy(low,msg+14,2);p=parity(msg+14,2,5);low[2]=(uint8_t)(p>>8);low[3]=(uint8_t)p;
        encode(expected,high,low);CHECK(!pqc_weaver_encode(code,msg)&&!memcmp(code,expected,sizeof(code)));
        CHECK(!pqc_weaver_decode(got,code)&&!memcmp(got,msg,16));
        unsigned a=trial%126,b=(a+1+trial%125)%126;flip(high,a);flip(high,b);
        /* High-layer flips leave the lower modular metric unchanged. An
         * arbitrary lower-layer codeword flip is not an independent channel:
         * cancellation can also disturb several high-layer decisions. The
         * full single/double lower BCH radius is checked in test_bch_t2. */
        encode(code,high,low);
        CHECK(!pqc_weaver_decode(got,code)&&!memcmp(got,msg,16));
    }
    memset(seed,0x5b,32);memcpy(domain,seed,32);domain[32]=0x4c;
    for(trial=0;trial<5;++trial){
        for(unsigned i=0;i<128;++i)buckets[i]=(int16_t)((128*trial+i)%512);
        CHECK(!pqc_weaver_lift(lifted,buckets,seed,128*trial));
        for(unsigned i=0;i<128;++i){
            unsigned c=trial*128+i;for(unsigned b=0;b<4;++b)domain[33+b]=(uint8_t)(c>>(8*b));
            CHECK(!pseudoXOF(768,domain,296,bytes));
            int center=(buckets[i]*3329+256)/512;int members[9];unsigned count=0;
            for(int error=-4;error<=4;++error){
                int x=(center+error+3329)%3329;
                if((((unsigned)x*512+1664)/3329&511)==(unsigned)buckets[i])members[count++]=x;
            }
            CHECK(count==6||count==7);unsigned selected=8;
            for(unsigned k=0;k<256;++k){
                unsigned value=0;for(unsigned b=0;b<3;++b)value|=((bytes[(3*k+b)/8]>>((3*k+b)&7))&1u)<<b;
                if(value<count){selected=value;break;}
            }
            CHECK(selected<count&&lifted[i]==members[selected]);
        }
    }
    memset(lifted,0xa5,sizeof(lifted));int16_t saved[128];memcpy(saved,lifted,sizeof(saved));
    CHECK(pqc_weaver_lift(lifted,buckets,seed,513)==-1&&!memcmp(lifted,saved,sizeof(saved)));
    CHECK(pqc_weaver_lift(lifted,buckets,seed,1)==-1&&!memcmp(lifted,saved,sizeof(saved)));
    buckets[127]=512;CHECK(pqc_weaver_lift(lifted,buckets,seed,0)==-1&&!memcmp(lifted,saved,sizeof(saved)));
    CHECK(pqc_weaver_lift(NULL,buckets,seed,0)==-1&&pqc_weaver_lift(lifted,NULL,seed,0)==-1&&pqc_weaver_lift(lifted,buckets,NULL,0)==-1);
    puts("Weaver-fixed:1024 independent polynomial-division codecs and two-error high-layer cases;640 lift prefix oracles covering512 buckets and argument atomicity pass");return 0;
}
