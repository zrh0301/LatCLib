#include "gf/gf256_1f5.h"
#include <stdio.h>

static unsigned oracle(unsigned a, unsigned b) {
    unsigned product = 0;
    for (unsigned i = 0; i < 8; ++i)
        if ((b >> i) & 1u) product ^= a << i;
    for (unsigned i = 15; i-- > 8;)
        if ((product >> i) & 1u) product ^= 0x1f5u << (i - 8);
    return product;
}

int main(void) {
    for (unsigned a = 0; a < 256; ++a) {
        for (unsigned b = 0; b < 256; ++b)
            if (pqc_gf256_1f5_mul((uint8_t)a, (uint8_t)b) != oracle(a, b)) return 1;
        if (pqc_gf256_1f5_sqr((uint8_t)a) != oracle(a, a)) return 2;
        const unsigned inverse = pqc_gf256_1f5_inv((uint8_t)a);
        if (a ? oracle(a, inverse) != 1 : inverse != 0) return 3;
    }
    puts("GF256 0x1f5: all 65536 products, 256 squares and inverses passed");
    return 0;
}
