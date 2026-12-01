#include "../../alg/ngcc_dkem/internal.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"DKEM codec line%d\n",__LINE__);return 1;}}while(0)
int main(void)
{
    int16_t k[256];uint8_t coins[32],sig[128],got[32],expect[32];unsigned long tested=0;
    for(unsigned value=0;value<3329;++value)for(unsigned bit=0;bit<2;++bit){
        memset(coins,bit?255:0,32);
        for(unsigned i=0;i<256;++i){int x=(int)((value+i)%3329);k[i]=(int16_t)(x-(x>1664?3329:0));}
        pqc_dkem_signal(sig,k,coins);
        for(unsigned i=0;i<256;++i){
            unsigned x=(unsigned)(k[i]+3329-(int)bit)%3329;
            unsigned expected=((16*x+1664)/3329)&15;
            CHECK(((sig[i/2]>>(4*(i&1)))&15u)==expected);++tested;
        }
    }
    for(unsigned value=0;value<3329;++value)for(unsigned signal=0;signal<16;++signal){
        memset(sig,(int)(signal*17),128);memset(expect,0,32);
        for(unsigned i=0;i<256;++i){
            int x=(int)((value+i)%3329);k[i]=(int16_t)(x-(x>1664?3329:0));
            int v=(x-(int)(signal*3329/16)+3329)%3329;
            if(v>1664)v-=3329;
            expect[i/8]|=(uint8_t)(((unsigned)v&1)<<(i&7));
        }
        pqc_dkem_derive(got,k,sig);CHECK(!memcmp(got,expect,32));
    }
    printf("DKEM: %lu independent signal coefficients and53264 full parity-reconciliation vectors pass\n",tested);return 0;
}
