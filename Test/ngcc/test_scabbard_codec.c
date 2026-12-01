/* Compile the private decoder here to test a single pair exhaustively at
 * selected rows, without adding a public single-pair entry point. */
#include "../../alg/ngcc_scabbard/pke.c"
#include <stdio.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Scabbard codec line %d\n",__LINE__);return 1;}}while(0)
static int oracle_distance(int a,int b,int q)
{int x=(a-b)%q;if(x<0)x+=q;return x>q/2?q-x:x;}
static unsigned oracle_decode(int x,int y)
{
    unsigned best=0;int score=0x7fffffff,cx=0,cy=0;
    for(unsigned k=0;k<4;++k){
        int a=(int)(k>>1)*4096+(int)(k&1)*1030;
        int b=(int)(k&1)*4096+(int)(k>>1)*1030;
        int dx=oracle_distance(x,a,8192),dy=oracle_distance(y,b,8192);
        if(dx*dx+dy*dy<score){score=dx*dx+dy*dy;best=k;cx=a;cy=b;}
    }
    best|=(unsigned)(oracle_distance(x,cx+8192,16384)<oracle_distance(x,cx,16384))<<3;
    best|=(unsigned)(oracle_distance(y,cy+8192,16384)<oracle_distance(y,cy,16384))<<2;
    return best;
}
int main(void)
{
    uint64_t pairs=0;uint8_t bytes[112],message[16],got[16];uint16_t p[64];
    for(unsigned bit=0;bit<896;++bit){
        memset(bytes,0,sizeof(bytes));bytes[bit/8]=(uint8_t)(1u<<(bit%8));
        unpack(p,bytes,14);
        for(unsigned i=0;i<64;++i){
            unsigned value=0;for(unsigned j=0;j<14;++j)value|=((bytes[(14*i+j)/8]>>((14*i+j)%8))&1u)<<j;
            CHECK(p[i]==value);
        }
    }
    for(unsigned k=0;k<16;++k){
        memset(message,(int)(k|(k<<4)),16);pqc_scabbard_encode(p,message);
        for(unsigned i=0;i<32;++i){
            CHECK(p[i]==8192*(k>>3)+4096*((k>>1)&1)+1030*(k&1));
            CHECK(p[i+32]==8192*((k>>2)&1)+4096*(k&1)+1030*((k>>1)&1));
        }
        pqc_scabbard_decode(got,p);CHECK(!memcmp(message,got,16));
        int base=8192*((k>>2)&1)+4096*(k&1)+1030*((k>>1)&1);
        for(int d=-1;d<=1;++d)for(int shift=0;shift<=4096;shift+=4096){
            int y=(base+d+shift+16384)%16384;
            for(int x=0;x<16384;++x){
                CHECK(decode_pair((uint16_t)x,(uint16_t)y)==oracle_decode(x,y));++pairs;
                CHECK(decode_pair((uint16_t)y,(uint16_t)x)==oracle_decode(y,x));++pairs;
            }
        }
    }
    printf("Scabbard:896 bit-serial matrix basis cases,16 codewords,%llu geometric two-stage decoder pairs passed\n",(unsigned long long)pairs);return 0;
}
