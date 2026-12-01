#include "poly/ring7129.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"ring7129 line %d\n",__LINE__);return 1;}}while(0)
static int mod(int64_t x){int r=(int)(x%7129);return r<0?r+7129:r;}
static int power(int x,unsigned e){int r=1;for(;e;e>>=1){if(e&1)r=mod((int64_t)r*x);x=mod((int64_t)x*x);}return r;}
static uint32_t rng=17;
static int16_t next(void){rng=1664525*rng+1013904223;return (int16_t)(rng>>16);}
static void cubic(int out[3],const int16_t *a,const int16_t *b,int root)
{int64_t c[5]={0};for(unsigned i=0;i<3;++i)for(unsigned j=0;j<3;++j)c[i+j]+=(int64_t)mod(a[i])*mod(b[j]);out[0]=mod(c[0]+root*c[3]);out[1]=mod(c[1]+root*c[4]);out[2]=mod(c[2]);}
int main(void)
{
    int16_t a[648],b[648],ta[648],tb[648],got[648],tmp[648];int roots[216];
    for(unsigned i=0;i<216;++i){roots[i]=mod((int64_t)pqc_q7129_zetas[108+i/2]*2105*(i%2?-1:1));CHECK(mod(power(roots[i],216)-power(roots[i],108)+1)==0);for(unsigned j=0;j<i;++j)CHECK(roots[i]!=roots[j]);}
    for(unsigned trial=0;trial<8;++trial){for(unsigned i=0;i<648;++i){a[i]=next();b[i]=next();}pqc_q7129_ntt(ta,a);memcpy(tmp,a,sizeof a);pqc_q7129_ntt(tmp,tmp);CHECK(!memcmp(ta,tmp,sizeof ta));
        for(unsigned lane=0;lane<216;++lane)for(unsigned residue=0;residue<3;++residue){int sum=0;for(unsigned k=216;k-->0;)sum=mod((int64_t)sum*roots[lane]+a[3*k+residue]);CHECK(sum==mod(ta[3*lane+residue]));}
        pqc_q7129_invntt(got,ta);for(unsigned i=0;i<648;++i)CHECK(mod(got[i])==mod(a[i]));
        memcpy(tmp,ta,sizeof ta);pqc_q7129_invntt(tmp,tmp);CHECK(!memcmp(tmp,got,sizeof tmp));
        pqc_q7129_invntt_mont(got,ta);for(unsigned i=0;i<648;++i)CHECK(mod(got[i])==mod((int64_t)1375*a[i]));
        pqc_q7129_ntt(tb,b);for(unsigned i=0;i<216;++i)pqc_q7129_basemul(got+3*i,ta+3*i,tb+3*i,(int16_t)(i%2?-pqc_q7129_zetas[108+i/2]:pqc_q7129_zetas[108+i/2]));pqc_q7129_invntt_mont(got,got);
        int64_t linear[1295]={0};for(unsigned i=0;i<648;++i)for(unsigned j=0;j<648;++j)linear[i+j]+=(int64_t)a[i]*b[j];
        for(unsigned i=1295;i-->648;){linear[i-324]+=linear[i];linear[i-648]-=linear[i];}
        for(unsigned i=0;i<648;++i)CHECK(mod(got[i])==mod(linear[i]));
    }
    for(unsigned trial=0;trial<4096;++trial){int16_t x[3],y[3],r[3],alias[3],inv[3];for(unsigned i=0;i<3;++i){x[i]=next();y[i]=next();}unsigned lane=trial%216;int16_t z=(int16_t)(lane%2?-pqc_q7129_zetas[108+lane/2]:pqc_q7129_zetas[108+lane/2]);int expected[3];cubic(expected,x,y,roots[lane]);pqc_q7129_basemul(r,x,y,z);for(unsigned i=0;i<3;++i)CHECK(mod((int64_t)r[i]*1375)==expected[i]);
        memcpy(alias,x,sizeof x);pqc_q7129_basemul(alias,alias,y,z);CHECK(!memcmp(alias,r,sizeof r));memcpy(alias,y,sizeof y);pqc_q7129_basemul(alias,x,alias,z);CHECK(!memcmp(alias,r,sizeof r));
        int rc=pqc_q7129_baseinv(inv,x,z);CHECK(!rc);cubic(expected,x,inv,roots[lane]);CHECK(expected[0]==1440&&expected[1]==0&&expected[2]==0);memcpy(alias,x,sizeof x);CHECK(!pqc_q7129_baseinv(alias,alias,z));CHECK(!memcmp(alias,inv,sizeof inv));}
    int16_t zero[3]={0},out[3]={1,2,3};CHECK(pqc_q7129_baseinv(out,zero,pqc_q7129_zetas[108])==1);CHECK(out[0]==1&&out[1]==2&&out[2]==3);
    for(int x=-32768;x<=32767;++x)CHECK(mod(x)==mod(pqc_q7129_center(x)));
    puts("ring7129: direct cubic-lane evaluations, 8 naive648 products,4096 cubic products/inverses, aliases and fullint16 normalization passed");return 0;
}
