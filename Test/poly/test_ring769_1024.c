#include "poly/ring769.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"ring769_1024:%d\n",__LINE__);return 1;}}while(0)
static int mod(int64_t x){int r=(int)(x%769);return r<0?r+769:r;}
static unsigned state=0x691027ee;
static unsigned word(void){state^=state<<13;state^=state>>17;state^=state<<5;return state;}
static int power(int a,unsigned n){int r=1;for(;n;n>>=1,a=mod(a*a))if(n&1)r=mod(r*a);return r;}
int main(void){
    int16_t a[1024],b[1024],fa[1024],fb[1024],c[1024];unsigned seen[769]={0};
    for(unsigned i=0;i<1024;++i)a[i]=(int16_t)((int)(word()%1537)-768);
    memcpy(fa,a,sizeof a);pqc_q769_ntt1024_raw(fa);
    for(unsigned j=0;j<128;++j){
        int root=mod((j&1?-1:1)*pqc_q769_zetas1024(64+j/2)*9);
        CHECK(!seen[root]++&&power(root,128)==768);
        for(unsigned lane=0;lane<8;++lane){int64_t s=0;int p=1;
            for(unsigned k=0;k<128;++k){s+=(int64_t)a[8*k+lane]*p;p=mod(p*root);}
            CHECK(mod(fa[8*j+lane])==mod(s));CHECK(fa[8*j+lane]>-6152&&fa[8*j+lane]<6152);
        }
    }
    pqc_q769_invntt1024(fa);
    for(unsigned i=0;i<1024;++i)CHECK(fa[i]==mod((int64_t)a[i]*171));
    /* The old int16 inverse overflowed at len=256: 24576+24576=49152.
     * Direct inverse evaluation of this constant transform has eight 598s. */
    for(unsigned i=0;i<1024;++i)fa[i]=768;
    pqc_q769_invntt1024(fa);
    for(unsigned i=0;i<1024;++i)CHECK(fa[i]==(i<8?598:0));
    for(unsigned t=0;t<8;++t){int64_t expected[1024]={0};
        for(unsigned i=0;i<1024;++i){a[i]=(int16_t)word();b[i]=(int16_t)word();}
        memcpy(fa,a,sizeof a);memcpy(fb,b,sizeof b);pqc_q769_ntt1024(fa);pqc_q769_ntt1024(fb);
        for(unsigned j=0;j<128;++j){int16_t z=(int16_t)((j&1?-1:1)*pqc_q769_zetas1024(64+j/2));
            pqc_q769_basemul8(c+8*j,fa+8*j,fb+8*j,z);
            int16_t alias[8];memcpy(alias,fa+8*j,sizeof alias);pqc_q769_basemul8(alias,alias,fb+8*j,z);CHECK(!memcmp(alias,c+8*j,sizeof alias));
            memcpy(alias,fb+8*j,sizeof alias);pqc_q769_basemul8(alias,fa+8*j,alias,z);CHECK(!memcmp(alias,c+8*j,sizeof alias));
        }
        pqc_q769_invntt1024(c);
        for(unsigned i=0;i<1024;++i)for(unsigned j=0;j<1024;++j)expected[(i+j)&1023]+=(i+j<1024?1:-1)*(int64_t)a[i]*b[j];
        for(unsigned i=0;i<1024;++i)CHECK(c[i]==mod(expected[i]));
    }
    puts("ring769_1024: direct roots/evaluation, inverse scaling, 8 schoolbook convolutions and aliases passed");return 0;
}
