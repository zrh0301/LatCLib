#include "poly/pow2.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"pow2 product line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=41;
static uint16_t next(void){state=state*1664525u+1013904223u;return (uint16_t)(state>>16);}
int main(void)
{
    uint16_t a[64],b[64],c[64],alias[64],scratch[283];int64_t expected[64];
    for(unsigned bits=1;bits<=16;++bits)for(unsigned trial=0;trial<8;++trial){
        uint16_t mask=(uint16_t)((UINT32_C(1)<<bits)-1);
        for(unsigned i=0;i<64;++i){a[i]=next();b[i]=next();}memset(expected,0,sizeof(expected));
        for(unsigned i=0;i<64;++i)for(unsigned j=0;j<64;++j){int64_t t=(int64_t)a[i]*b[j];if(i+j<64)expected[i+j]+=t;else expected[i+j-64]-=t;}
        CHECK(!pqc_poly64_mul_negacyclic_pow2(c,a,b,bits,scratch,283));
        for(unsigned i=0;i<64;++i)CHECK(c[i]==((uint16_t)expected[i]&mask));
        memcpy(alias,a,sizeof(a));CHECK(!pqc_poly64_mul_negacyclic_pow2(alias,alias,b,bits,scratch,283));CHECK(!memcmp(alias,c,sizeof(c)));
        memcpy(alias,b,sizeof(b));CHECK(!pqc_poly64_mul_negacyclic_pow2(alias,a,alias,bits,scratch,283));CHECK(!memcmp(alias,c,sizeof(c)));
    }
    memset(c,0xa5,sizeof c);memcpy(alias,c,sizeof c);memset(scratch,0xa5,sizeof scratch);
    CHECK(pqc_poly64_mul_negacyclic_pow2(c,a,b,0,scratch,283));CHECK(pqc_poly64_mul_negacyclic_pow2(c,a,b,17,scratch,283));
    CHECK(pqc_poly64_mul_negacyclic_pow2(c,a,b,12,scratch,282));CHECK(pqc_poly64_mul_negacyclic_pow2(c,a,b,12,NULL,283));CHECK(!memcmp(c,alias,sizeof c));
    CHECK(pqc_poly64_mul_negacyclic_pow2(NULL,a,b,12,scratch,283));CHECK(pqc_poly64_mul_negacyclic_pow2(c,NULL,b,12,scratch,283));CHECK(pqc_poly64_mul_negacyclic_pow2(c,a,NULL,12,scratch,283));
    for(unsigned i=0;i<283;++i)CHECK(scratch[i]==0xa5a5);
    puts("pow2: all exponents 1..16, full uint16 input, schoolbook products, aliases and argument contracts passed");return 0;
}
