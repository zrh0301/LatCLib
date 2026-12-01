#include "poly/ntt16.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int mod(int64_t x) { int r=(int)(x%3329); return r<0?r+3329:r; }
static int power(int a,unsigned n) {int r=1; for(;n;n>>=1,a=mod(a*a)) if(n&1) r=mod(r*a); return r;}
static unsigned reverse6(unsigned x) {unsigned r=0;for(unsigned i=0;i<6;++i){r=2*r+(x&1);x>>=1;}return r;}
static uint32_t rng=0x913237;
static int16_t sample(void) {rng^=rng<<13;rng^=rng>>17;rng^=rng<<5;return (int16_t)((int)(rng%6659)-3329);}
int main(void)
{
    for(unsigned t=0;t<80;++t) {
        int16_t a[64],b[64],u[64],v[64];
        for(unsigned i=0;i<64;++i) {
            a[i]=t<64?(i==t?1:0):sample(); b[i]=sample();
        }
        memcpy(u,a,sizeof(u));memcpy(v,b,sizeof(v));pqc_ntt64(u);pqc_ntt64(v);
        for(unsigned j=0;j<64;++j) {
            int x=power(33,2*reverse6(j)+1),y=0;
            for(int i=63;i>=0;--i)y=mod(y*x+a[i]);
            if(mod(u[j])!=y || u[j]<=-3329 || u[j]>=3329) return 1;
        }
        int16_t roundtrip[64];memcpy(roundtrip,u,sizeof(u));pqc_invntt64(roundtrip);
        for(unsigned i=0;i<64;++i)if(mod(roundtrip[i])!=mod(a[i]))return 2;
        for(unsigned i=0;i<64;++i)u[i]=(int16_t)mod((int32_t)u[i]*v[i]);
        pqc_invntt64(u);
        for(unsigned k=0;k<64;++k) {
            int64_t expected=0;
            for(unsigned i=0;i<64;++i)for(unsigned j=0;j<64;++j)
                if((i+j)%64==k)expected+=(i+j<64?1:-1)*(int64_t)a[i]*b[j];
            if(mod(u[k])!=mod(expected))return 3;
        }
    }
    puts("NTT64: 64 independent basis evaluations and 80 schoolbook products passed");return 0;
}
