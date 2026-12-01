#include "gf/gf2ext.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) {fprintf(stderr,"line %d: %s\n",__LINE__,#x);return 1;} } while(0)
/* Independent binary-polynomial extended Euclid, one byte per coefficient.
 * Deliberately no shared multiplication, squaring or addition-chain code. */
static int degree(const uint8_t p[512]) {
    for(int i=511;i>=0;--i)if(p[i])return i;
    return -1;
}
static void swap(uint8_t a[512],uint8_t b[512]) {
    for(unsigned i=0;i<512;++i){uint8_t t=a[i];a[i]=b[i];b[i]=t;}
}
static void shift_xor(uint8_t a[512],const uint8_t b[512],unsigned n) {
    for(unsigned i=0;i+n<512;++i)a[i+n]^=b[i];
}
static pqc_gf2ext160 inverse_oracle(pqc_gf2ext160 a) {
    uint8_t u[512]={0},v[512]={0},g[512]={1},h[512]={0};
    pqc_gf2ext160 result={{0,0,0}};
    for(unsigned i=0;i<160;++i)u[i]=(uint8_t)((a.values[i/64]>>(i%64))&1);
    if(degree(u)<0)return result;
    v[160]=v[5]=v[3]=v[2]=v[0]=1;
    while(degree(u)>0) {
        int d=degree(u)-degree(v);
        if(d<0){swap(u,v);swap(g,h);d=-d;}
        shift_xor(u,v,(unsigned)d);shift_xor(g,h,(unsigned)d);
    }
    for(int d=degree(g);d>=160;d=degree(g)) {
        unsigned k=(unsigned)(d-160);
        g[k+160]^=1;g[k+5]^=1;g[k+3]^=1;g[k+2]^=1;g[k]^=1;
    }
    for(unsigned i=0;i<160;++i)result.values[i/64]|=(uint64_t)g[i]<<(i%64);
    return result;
}
static uint64_t next(uint64_t *s) {
    *s^=*s<<13;*s^=*s>>7;*s^=*s<<17;return *s;
}
int main(void) {
    uint64_t seed=UINT64_C(0xa30b573cd2946ef1);
    unsigned cases=0;
    for(unsigned t=0;t<512;++t) {
        pqc_gf2ext160 a={{0,0,0}},got,alias,product;
        if(t<160)a.values[t/64]=UINT64_C(1)<<(t%64);
        else if(t>160)for(unsigned j=0;j<3;++j)a.values[j]=next(&seed);
        pqc_gf2ext160 expected=inverse_oracle(a);
        pqc_gf2ext160_inv(&got,&a);CHECK(!memcmp(&got,&expected,sizeof(got)));
        alias=a;pqc_gf2ext160_inv(&alias,&alias);CHECK(!memcmp(&alias,&expected,sizeof(alias)));
        a.values[2]^=UINT64_C(0xffffffff00000000);
        pqc_gf2ext160_inv(&got,&a);CHECK(!memcmp(&got,&expected,sizeof(got)));
        pqc_gf2ext160_mul(&product,&a,&got);
        CHECK(product.values[0]==(t==160?0:1)&&!product.values[1]&&!product.values[2]);
        ++cases;
    }
    printf("GF160 inverse: %u independent extended-Euclid cases, exact alias and ignored high bits passed\n",cases);
    return 0;
}
