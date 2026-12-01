#include "gf/gf256_11d_fft.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"GF11d FFT line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=41;
static uint16_t next(void){state=state*1664525u+1013904223u;return (uint16_t)(state>>16);}
static uint8_t mul(uint8_t a,uint8_t b)
{unsigned r=0;for(unsigned i=0;i<8;++i)if((b>>i)&1)r^=(unsigned)a<<i;for(int i=14;i>=8;--i)if((r>>i)&1)r^=0x11du<<(i-8);return (uint8_t)r;}
static unsigned reverse(unsigned x)
{unsigned r=0;for(unsigned i=0;i<8;++i){r=(r<<1)|(x&1);x>>=1;}return r;}
int main(void)
{
    uint16_t in[16],out[256],expected[256],alias[256];uint8_t roots[256],wanted[256],power[255];power[0]=1;
    for(unsigned j=1;j<255;++j)power[j]=mul(power[j-1],2);
    for(unsigned count=1;count<=16;++count)for(unsigned trial=0;trial<32;++trial){
        for(unsigned j=0;j<16;++j)in[j]=next();
        for(unsigned x=0;x<256;++x){uint8_t v=0;for(unsigned j=count;j-->0;)v=mul(v,(uint8_t)x)^(uint8_t)in[j];expected[reverse(x)]=v;}
        CHECK(!pqc_gf256_11d_fft16(out,in,count));CHECK(!memcmp(out,expected,sizeof out));
        memcpy(alias,in,sizeof in);CHECK(!pqc_gf256_11d_fft16(alias,alias,count));CHECK(!memcmp(alias,out,sizeof out));
        memset(roots,0x5a,sizeof roots);memcpy(wanted,roots,sizeof roots);wanted[0]^=(uint8_t)((out[0]==0)^(out[128]==0));
        for(unsigned j=1;j<255;++j)wanted[j]^=(uint8_t)(out[reverse(power[255-j])]==0);
        CHECK(!pqc_gf256_11d_fft16_roots_xor(roots,out));CHECK(!memcmp(roots,wanted,sizeof roots));
    }
    memset(out,0xa5,sizeof out);memcpy(expected,out,sizeof out);
    CHECK(pqc_gf256_11d_fft16(out,in,0));CHECK(pqc_gf256_11d_fft16(out,in,17));CHECK(pqc_gf256_11d_fft16(out,NULL,1));CHECK(pqc_gf256_11d_fft16(NULL,in,1));CHECK(!memcmp(out,expected,sizeof out));
    memcpy(wanted,roots,sizeof roots);CHECK(pqc_gf256_11d_fft16_roots_xor(roots,NULL));CHECK(pqc_gf256_11d_fft16_roots_xor(NULL,out));CHECK(!memcmp(roots,wanted,sizeof roots));
    puts("GF11d FFT16: 512 independent Horner comparisons, aliases, root maps and argument contracts passed");return 0;
}
