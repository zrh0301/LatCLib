#include "poly/ring257.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"ring257 line %d\n",__LINE__);return 1;}}while(0)
static int mod(int64_t x){int r=(int)(x%257);return r<0?r+257:r;}
static unsigned reverse(unsigned x){unsigned r=0;for(unsigned i=0;i<7;++i){r=(r<<1)|(x&1);x>>=1;}return r;}
static int power(int a,unsigned n){int r=1;while(n){if(n&1)r=mod(r*a);a=mod(a*a);n>>=1;}return r;}
static unsigned state=19;
static unsigned next(void){state=state*1664525u+1013904223u;return state;}
int main(void)
{
    int16_t a[512],b[512],x[512],y[512],z[512],alias[512];int64_t expected[512];
    for(unsigned trial=0;trial<4;++trial){
        for(unsigned i=0;i<512;++i){a[i]=(int16_t)next();b[i]=(int16_t)next();x[i]=a[i];y[i]=b[i];}
        pqc_q257_ntt512(x);pqc_q257_ntt512(y);
        for(unsigned lane=0;lane<128;++lane){
            int root=power(3,2*reverse(lane)+1);
            for(unsigned j=0;j<4;++j){int64_t sum=0;int factor=1;
                for(unsigned k=0;k<128;++k){sum+=(int64_t)a[4*k+j]*factor;factor=mod(factor*root);}
                CHECK(mod(x[4*lane+j])==mod(sum));
            }
        }
        pqc_q257_mul512(z,x,y);
        memcpy(alias,x,sizeof(alias));pqc_q257_mul512(alias,alias,y);CHECK(!memcmp(alias,z,sizeof(z)));
        memcpy(alias,y,sizeof(alias));pqc_q257_mul512(alias,x,alias);CHECK(!memcmp(alias,z,sizeof(z)));
        memset(expected,0,sizeof(expected));
        for(unsigned i=0;i<512;++i)for(unsigned j=0;j<512;++j){int64_t t=(int64_t)a[i]*b[j];if(i+j<512)expected[i+j]+=t;else expected[i+j-512]-=t;}
        pqc_q257_invntt512(z);pqc_q257_invntt512(x);
        for(unsigned i=0;i<512;++i){CHECK(mod(z[i])==mod(expected[i]));CHECK(mod(x[i])==mod(a[i]));CHECK(z[i]>=-128&&z[i]<=128);}
        pqc_q257_ntt512(x);CHECK(!pqc_q257_inverse512(y,x));
        memcpy(alias,x,sizeof(alias));CHECK(!pqc_q257_inverse512(alias,alias));CHECK(!memcmp(alias,y,sizeof(y)));
        pqc_q257_invntt512(y);memset(expected,0,sizeof(expected));
        for(unsigned i=0;i<512;++i)for(unsigned j=0;j<512;++j){int64_t t=(int64_t)a[i]*y[j];if(i+j<512)expected[i+j]+=t;else expected[i+j-512]-=t;}
        for(unsigned i=0;i<512;++i)CHECK(mod(expected[i])==(i==0));
    }
    for(unsigned lane=0;lane<128;++lane){
        for(unsigned i=0;i<512;++i)x[i]=(int16_t)(i%4==0);
        memset(x+4*lane,0,4*sizeof(*x));memcpy(alias,x,sizeof(x));
        memset(y,0x5a,sizeof(y));memcpy(z,y,sizeof(z));
        CHECK(pqc_q257_inverse512(y,x)==1);CHECK(!memcmp(y,z,sizeof(y)));
        CHECK(pqc_q257_inverse512(x,x)==1);CHECK(!memcmp(x,alias,sizeof(x)));
    }
    puts("ring257: direct evaluation, inverse transforms, schoolbook products/inverses, aliases and singular factors passed");return 0;
}
