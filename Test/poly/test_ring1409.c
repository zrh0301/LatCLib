#include "poly/ring1409.h"
#include <stdio.h>
#include <string.h>
static int mod(int64_t a) {int r=(int)(a%1409);return r<0?r+1409:r;}
static int power(int a,unsigned e) {int r=1;while(e){if(e&1)r=mod(r*a);a=mod(a*a);e>>=1;}return r;}
static unsigned reverse6(unsigned n) {unsigned r=0;for(unsigned i=0;i<6;++i){r=(r<<1)|(n&1);n>>=1;}return r;}
static unsigned state=7;
static unsigned draw(void) {state=1664525u*state+1013904223u;return state;}
#define CHECK(c) do {if(!(c)){fprintf(stderr,"q1409 line %d\n",__LINE__);return 1;}} while(0)
int main(void)
{
    CHECK(power(21,64)==1408 && power(21,128)==1);
    for(unsigned trial=0;trial<8;++trial) {
        pqc_q1409_poly a,b,an,bn,c,d,inverse;
        int64_t expected[512]={0};
        for(unsigned i=0;i<512;++i){a.coeffs[i]=(int16_t)((int)(draw()%2817)-1408);b.coeffs[i]=(int16_t)((int)(draw()%2817)-1408);}
        an=a;bn=b;pqc_q1409_ntt512(&an);pqc_q1409_ntt512(&bn);
        for(unsigned row=0;row<8;++row)for(unsigned j=0;j<64;++j){
            int x=power(21,2*reverse6(j)+1),y=0;
            for(int k=63;k>=0;--k)y=mod(y*x+a.coeffs[row*64+(unsigned)k]);
            CHECK(mod(an.coeffs[row*64+j])==y);
        }
        for(unsigned i=0;i<512;++i)for(unsigned j=0;j<512;++j){
            unsigned e=i/64+8*(i%64)+j/64+8*(j%64);int sign=e>=512?-1:1;e%=512;
            expected[(e%8)*64+e/8]+=(int64_t)sign*a.coeffs[i]*b.coeffs[j];
        }
        pqc_q1409_mont_mul(&c,&an,&bn);
        d=an;pqc_q1409_mont_mul(&d,&d,&bn);CHECK(!memcmp(&c,&d,sizeof(c)));
        d=bn;pqc_q1409_mont_mul(&d,&an,&d);CHECK(!memcmp(&c,&d,sizeof(c)));
        pqc_q1409_reduce(&c);pqc_q1409_invntt512(&c);
        for(unsigned i=0;i<512;++i)CHECK(mod(c.coeffs[i])==mod(expected[i]));
        int unit=pqc_q1409_mont2_inverse(&inverse,&an);
        CHECK(unit==pqc_q1409_mont2_inverse_judge(&an));
        d=an;CHECK(pqc_q1409_mont2_inverse(&d,&d)==unit);
        if(unit){CHECK(!memcmp(&d,&inverse,sizeof(d)));pqc_q1409_mont_mul(&c,&an,&inverse);for(unsigned i=0;i<512;++i)CHECK(mod(c.coeffs[i])==(i<64?722:0));}
    }
    for(unsigned column=0;column<64;++column){
        pqc_q1409_poly a={{0}},out,saved;
        for(unsigned j=0;j<64;++j)a.coeffs[j]=1;
        a.coeffs[column]=0;memset(&out,0x5a,sizeof(out));saved=out;
        CHECK(!pqc_q1409_mont2_inverse(&out,&a));CHECK(!memcmp(&out,&saved,sizeof(out)));
        CHECK(!pqc_q1409_mont2_inverse_judge(&a));
    }
    puts("q1409: direct Horner, signed-boundary schoolbook products, alias and 64 singular factors PASS");
    return 0;
}
