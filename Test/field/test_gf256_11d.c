#include "gf/gf256_11d.h"
#include <stdio.h>

/* Independent carry-less polynomial product followed by long division. */
static unsigned reference_mul(unsigned a, unsigned b)
{
    unsigned p = 0;
    for (unsigned i = 0; i < 8; ++i)
        if ((b >> i) & 1u) p ^= a << i;
    for (int degree = 14; degree >= 8; --degree)
        if ((p >> degree) & 1u) p ^= 0x11du << (degree - 8);
    return p;
}

int main(void)
{
    for (unsigned a = 0; a < 256; ++a) {
        for (unsigned b = 0; b < 256; ++b)
            if (pqc_gf256_11d_mul((unsigned char)a, (unsigned char)b) != reference_mul(a,b)) {
                fprintf(stderr, "GF256/11d multiplication mismatch: %u %u\n", a, b);
                return 1;
            }
        if (pqc_gf256_11d_sqr((unsigned char)a) != reference_mul(a,a) ||
            reference_mul(a,pqc_gf256_11d_inv((unsigned char)a)) != (a != 0) ||
            (a == 0 && pqc_gf256_11d_inv(0) != 0)) return 1;
    }
    puts("GF256/11d: all 65536 products, squares and inverses passed");
    return 0;
}
