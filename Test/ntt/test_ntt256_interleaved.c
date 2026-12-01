#include "poly/ntt16.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static uint32_t state=17;
static uint32_t next(void){state=state*1664525u+1013904223u;return state;}
static int mod(int64_t x){int r=(int)(x%3329);return r<0?r+3329:r;}
static int power(int a,unsigned e){int r=1;while(e){if(e&1)r=r*a%3329;a=a*a%3329;e>>=1;}return r;}
static unsigned reverse7(unsigned x){unsigned r=0;for(unsigned i=0;i<7;++i){r=2*r+(x&1);x>>=1;}return r;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"interleaved256 line%d\n",__LINE__);return 1;}}while(0)
int main(void)
{
    int16_t a[256],b[256],x[256],y[256],z[256],alias[256];int64_t convolution[256];
    for(unsigned trial=0;trial<24;++trial){
        for(unsigned i=0;i<256;++i){a[i]=(int16_t)((int)(next()%6659)-3329);b[i]=(int16_t)((int)(next()%6659)-3329);}
        memcpy(x,a,sizeof(x));memcpy(y,b,sizeof(y));pqc_ntt256_interleaved(x);pqc_ntt256_interleaved(y);
        for(unsigned lane=0;lane<128;++lane){
            int root=power(17,2*reverse7(lane)+1),ev=0,odd=0;
            for(unsigned i=128;i-->0;){ev=mod((int64_t)ev*root+a[2*i]);odd=mod((int64_t)odd*root+a[2*i+1]);}
            CHECK(mod(x[2*lane])==ev&&mod(x[2*lane+1])==odd);
        }
        memcpy(alias,x,sizeof(alias));pqc_invntt256_interleaved_tomont(alias);
        for(unsigned i=0;i<256;++i)CHECK(mod(alias[i])==mod((int64_t)a[i]*(65536%3329)));
        CHECK(!pqc_ntt256_interleaved_mont_mul(z,x,y));
        memcpy(alias,x,sizeof(alias));CHECK(!pqc_ntt256_interleaved_mont_mul(alias,alias,y));CHECK(!memcmp(z,alias,sizeof(z)));
        memcpy(alias,y,sizeof(alias));CHECK(!pqc_ntt256_interleaved_mont_mul(alias,x,alias));CHECK(!memcmp(z,alias,sizeof(z)));
        pqc_invntt256_interleaved_tomont(z);memset(convolution,0,sizeof(convolution));
        for(unsigned i=0;i<256;++i)for(unsigned j=0;j<256;++j){
            unsigned k=i+j;convolution[k%256]+=(int64_t)a[i]*b[j]*(k<256?1:-1);
        }
        for(unsigned i=0;i<256;++i)CHECK(mod(z[i])==mod(convolution[i]));
        CHECK(!pqc_ntt256_interleaved_mont_mul(z,x,x));
        memcpy(alias,x,sizeof(alias));CHECK(!pqc_ntt256_interleaved_mont_mul(alias,alias,alias));CHECK(!memcmp(z,alias,sizeof(z)));
    }
    puts("interleaved256:24 direct even/odd evaluations,scaled inverse,naive negacyclic products and all exact aliases pass");return 0;
}
