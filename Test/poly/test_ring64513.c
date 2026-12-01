#include "poly/ring64513.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"ring64513 line %d\n",__LINE__);return 1;}}while(0)
static int mod(int64_t x){int r=(int)(x%64513);return r<0?r+64513:r;}
static unsigned reverse(unsigned x){unsigned r=0;for(unsigned i=0;i<7;++i){r=(r<<1)|(x&1);x>>=1;}return r;}
static int power(int a,unsigned n){int r=1;while(n){if(n&1)r=mod((int64_t)r*a);a=mod((int64_t)a*a);n>>=1;}return r;}
static uint32_t state=79;
static int32_t next(void){state=state*1664525u+1013904223u;return (int32_t)((int64_t)state-(int64_t)(state>>31)*INT64_C(4294967296));}
int main(void)
{
    int32_t a[512],b[512],x[512],y[512],z[512],alias[512];int64_t expected[512];
    for(unsigned trial=0;trial<4;++trial){
        for(unsigned i=0;i<512;++i){a[i]=next();b[i]=next();x[i]=a[i];y[i]=b[i];}
        pqc_q64513_ntt512(x);pqc_q64513_ntt512(y);
        for(unsigned lane=0;lane<128;++lane){
            int root=power(45056,2*reverse(lane)+1);
            for(unsigned j=0;j<4;++j){int64_t sum=0;int factor=1;
                for(unsigned k=0;k<128;++k){sum+=(int64_t)a[4*k+j]*factor;factor=mod((int64_t)factor*root);}
                CHECK(mod(x[4*lane+j])==mod(sum));
            }
        }
        pqc_q64513_mul512(z,x,y);
        memcpy(alias,x,sizeof(alias));pqc_q64513_mul512(alias,alias,y);CHECK(!memcmp(alias,z,sizeof(z)));
        memcpy(alias,y,sizeof(alias));pqc_q64513_mul512(alias,x,alias);CHECK(!memcmp(alias,z,sizeof(z)));
        memset(expected,0,sizeof(expected));
        for(unsigned i=0;i<512;++i)for(unsigned j=0;j<512;++j){int64_t t=(int64_t)mod(a[i])*mod(b[j]);if(i+j<512)expected[i+j]+=t;else expected[i+j-512]-=t;}
        pqc_q64513_invntt512(z);pqc_q64513_invntt512(x);
        for(unsigned i=0;i<512;++i){CHECK(mod(z[i])==mod(expected[i]));CHECK(mod(x[i])==mod(a[i]));CHECK(z[i]>=-32256&&z[i]<=32256);}
    }
    puts("ring64513: direct evaluation, inverse transforms, schoolbook convolution and aliases passed");return 0;
}
