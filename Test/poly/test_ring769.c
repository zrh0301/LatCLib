#include "poly/ring769.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"ring769 line %d\n",__LINE__); return 1; } } while(0)
static int mod(int64_t x) { int r=(int)(x%769); return r<0?r+769:r; }
static uint32_t state=0x80918725;
static uint32_t word(void) { state^=state<<13; state^=state>>17; state^=state<<5; return state; }
static int powq(int a,unsigned e) { int r=1; while(e) { if(e&1)r=mod(r*a); a=mod(a*a); e>>=1; } return r; }
static void quartic(int out[4],const int16_t a[4],const int16_t b[4],int root)
{
    int64_t t[7]={0};
    for(unsigned i=0;i<4;++i)for(unsigned j=0;j<4;++j)t[i+j]+=(int64_t)a[i]*b[j];
    for(unsigned i=4;i<7;++i)t[i-4]+=t[i]*root;
    for(unsigned i=0;i<4;++i)out[i]=mod(t[i]);
}
int main(void)
{
    for(int x=INT16_MIN;x<=INT16_MAX;++x) {
        CHECK(pqc_q769_canonical((int16_t)x)==mod(x));
        CHECK(mod(pqc_q769_barrett_reduce((int16_t)x))==mod(x));
    }
    for(int x=0;x<769;++x) CHECK(mod(x*pqc_q769_inverse((int16_t)x))==(x!=0));
    int16_t a[512],b[512],fa[512],fb[512],c[512];
    for(unsigned i=0;i<512;++i)a[i]=(int16_t)word();
    memcpy(fa,a,sizeof(a));pqc_q769_ntt(fa);
    unsigned seen[769]={0};
    for(unsigned j=0;j<128;++j) {
        int root=mod((j&1?-1:1)*pqc_q769_zetas[64+j/2]*9);
        CHECK(!seen[root]++ && powq(root,128)==768);
        for(unsigned lane=0;lane<4;++lane) {
            int64_t sum=0; int power=1;
            for(unsigned k=0;k<128;++k) { sum+=(int64_t)a[4*k+lane]*power; power=mod(power*root); }
            CHECK(mod(fa[4*j+lane])==mod(sum));
        }
    }
    pqc_q769_invntt(fa);
    for(unsigned i=0;i<512;++i) CHECK(mod(fa[i])==mod((int64_t)a[i]*171));
    for(unsigned trial=0;trial<4;++trial) {
        int64_t expected[512]={0};
        for(unsigned i=0;i<512;++i) { a[i]=(int16_t)((int)(word()%1537)-768); b[i]=(int16_t)((int)(word()%1537)-768); }
        for(unsigned i=0;i<512;++i) for(unsigned j=0;j<512;++j)
            expected[(i+j)&511]+=(i+j<512?1:-1)*(int64_t)a[i]*b[j];
        memcpy(fa,a,sizeof(a));memcpy(fb,b,sizeof(b));pqc_q769_ntt(fa);pqc_q769_ntt(fb);
        for(unsigned j=0;j<128;++j) {
            int16_t z=(int16_t)((j&1?-1:1)*pqc_q769_zetas[64+j/2]);
            pqc_q769_basemul(c+4*j,fa+4*j,fb+4*j,z);
        }
        pqc_q769_invntt(c);
        for(unsigned i=0;i<512;++i)CHECK(mod(c[i])==mod(expected[i]));
    }
    for(unsigned trial=0;trial<4096;++trial) {
        int16_t x[4],y[4],out[4],alias[4],inv[4];int reference[4];
        int16_t z=pqc_q769_zetas[64+trial%64];int root=mod(z*9);
        for(unsigned i=0;i<4;++i){x[i]=(int16_t)word();y[i]=(int16_t)word();}
        quartic(reference,x,y,root);pqc_q769_basemul(out,x,y,z);
        for(unsigned i=0;i<4;++i)CHECK(mod(out[i]*171)==reference[i]);
        memcpy(alias,x,sizeof(x));pqc_q769_basemul(alias,alias,y,z);CHECK(!memcmp(alias,out,sizeof(out)));
        memcpy(alias,y,sizeof(y));pqc_q769_basemul(alias,x,alias,z);CHECK(!memcmp(alias,out,sizeof(out)));
        if(pqc_q769_baseinv(inv,x,z)==0) {
            quartic(reference,x,inv,root);
            CHECK(reference[0]==1 && reference[1]==0 && reference[2]==0 && reference[3]==0);
            memcpy(alias,x,sizeof(x));CHECK(pqc_q769_baseinv(alias,alias,z)==0 && !memcmp(alias,inv,sizeof(inv)));
        }
    }
    int16_t zero[4]={0},guard[4]={11,22,33,44},saved[4];memcpy(saved,guard,sizeof(guard));
    CHECK(pqc_q769_baseinv(guard,zero,pqc_q769_zetas[64])!=0 && !memcmp(guard,saved,sizeof(guard)));
    puts("ring769: all int16 reductions, direct NTT, schoolbook products, 4096 quartic products/inverses/aliases passed");
    return 0;
}
