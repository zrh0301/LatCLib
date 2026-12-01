#include "poly/gf2x.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static void oracle(uint64_t out[2], uint64_t a, uint64_t b) {
    unsigned char c[128]={0};out[0]=out[1]=0;
    for(unsigned i=0;i<64;++i)for(unsigned j=0;j<64;++j)c[i+j]^=(unsigned char)(((a>>i)&1)&((b>>j)&1));
    for(unsigned i=0;i<128;++i)out[i/64]|=(uint64_t)c[i]<<(i%64);
}
static uint64_t next(uint64_t *s){*s^=*s<<13;*s^=*s>>7;*s^=*s<<17;return *s;}
int main(void){
    uint64_t got[2],want[2],a,b,state=UINT64_C(0xade23c7989017dbe);
    for(unsigned i=0;i<64;++i)for(unsigned j=0;j<64;++j){
        a=UINT64_C(1)<<i;b=UINT64_C(1)<<j;oracle(want,a,b);pqc_gf2x_mul64(got,a,b);
        if(memcmp(got,want,sizeof(got)))return 1;
    }
    for(unsigned i=0;i<1024;++i){
        a=next(&state);b=next(&state);if(i==0)a=0;if(i==1)a=UINT64_MAX;
        oracle(want,a,b);pqc_gf2x_mul64(got,a,b);if(memcmp(got,want,sizeof(got)))return 2;
        got[0]=a;got[1]=b;pqc_gf2x_mul64(got,got[0],got[1]);if(memcmp(got,want,sizeof(got)))return 3;
    }
    puts("GF2x64: 4096 basis + 1024 dense/alias independent products passed");return 0;
}
