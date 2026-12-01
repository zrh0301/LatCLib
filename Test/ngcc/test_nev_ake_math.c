#include "../../alg/ngcc_nev_ake/reference/math.h"
#include <stdio.h>
#include <string.h>

static int mod(int64_t a) { int r=(int)(a%1409); return r<0?r+1409:r; }
static unsigned rng_state=1;
static unsigned draw(void) { rng_state=1664525u*rng_state+1013904223u;return rng_state; }
#define CHECK(c) do { if (!(c)) {fprintf(stderr,"NEV math line %d\n",__LINE__);return 1;} } while (0)
int main(void)
{
    /* The scalar Montgomery inverse identity is checked for every int16. */
    const int R=65536%1409;
    for (int a=-32768;a<=32767;++a) {
        int b=pqc_nev_mont2_inv((int16_t)a);
        CHECK(mod((int64_t)a*b)==(mod(a)?mod((int64_t)R*R):0));
        CHECK(mod(barrett_reduce((int16_t)a))==mod(a));
    }
    for (unsigned trial=0;trial<16;++trial) {
        poly a,b,an,bn,c,inverse;
        int64_t oracle[512]={0};
        for (unsigned i=0;i<512;++i) {
            a.coeffs[i]=(int16_t)(draw()%1409);
            b.coeffs[i]=(int16_t)(draw()%1409);
        }
        an=a;bn=b;
        pqc_nev_poly_ntt(&an);pqc_nev_poly_ntt(&bn);
        c=an;pqc_nev_poly_invntt(&c);
        for (unsigned i=0;i<512;++i) CHECK(mod(c.coeffs[i])==mod((int64_t)R*a.coeffs[i]));
        /* The reference stores X^row * (X^8)^column at row*64+column. */
        for (unsigned i=0;i<512;++i) for(unsigned j=0;j<512;++j) {
            unsigned exponent=(i/64+8*(i%64))+(j/64+8*(j%64));
            int sign=exponent>=512?-1:1;exponent%=512;
            unsigned index=(exponent%8)*64+exponent/8;
            oracle[index]+=(int64_t)sign*a.coeffs[i]*b.coeffs[j];
        }
        pqc_nev_poly_mont_mul(&c,&an,&bn);pqc_nev_poly_reduce(&c);pqc_nev_poly_invntt(&c);
        for(unsigned i=0;i<512;++i) CHECK(mod(c.coeffs[i])==mod(oracle[i]));
        int inv=pqc_nev_poly_mont2_inverse(&inverse,&an);
        CHECK(inv==pqc_nev_poly_mont2_inverse_judge(&an));
        if(inv) {
            pqc_nev_poly_mont_mul(&c,&inverse,&an);
            for(unsigned i=0;i<512;++i) CHECK(mod(c.coeffs[i])==(i<64?R:0));
        }
        uint8_t encoded[672];pqc_nev_poly_tobytes(encoded,&a);
        CHECK(pqc_nev_poly_canonical(encoded));pqc_nev_poly_frombytes(&b,encoded);
        CHECK(!memcmp(&a,&b,sizeof(a)));
    }
    poly zero={{0}},inv;
    CHECK(!pqc_nev_poly_mont2_inverse(&inv,&zero));
    CHECK(!pqc_nev_poly_mont2_inverse_judge(&zero));
    puts("NEV arithmetic: 65536 scalar inverses/reductions, 16 independent negacyclic products, polynomial inverses and codec PASS");
    return 0;
}
