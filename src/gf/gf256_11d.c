#include "gf/gf256_11d.h"

uint8_t pqc_gf256_11d_mul(uint8_t a, uint8_t b)
{
    uint32_t x = a, y = b, product = 0;
    for (unsigned i = 0; i < 8; ++i) {
        product ^= x & (0u - (y & 1u));
        x = ((x << 1) ^ (0x11du & (0u - (x >> 7)))) & 255u;
        y >>= 1;
    }
    return (uint8_t)product;
}

uint8_t pqc_gf256_11d_sqr(uint8_t a)
{
    return pqc_gf256_11d_mul(a, a);
}

uint8_t pqc_gf256_11d_inv(uint8_t a)
{
    const uint8_t a2 = pqc_gf256_11d_sqr(a);
    const uint8_t a3 = pqc_gf256_11d_mul(a2, a);
    const uint8_t a6 = pqc_gf256_11d_sqr(a3);
    const uint8_t a12 = pqc_gf256_11d_sqr(a6);
    const uint8_t a15 = pqc_gf256_11d_mul(a12, a3);
    const uint8_t a30 = pqc_gf256_11d_sqr(a15);
    const uint8_t a60 = pqc_gf256_11d_sqr(a30);
    const uint8_t a120 = pqc_gf256_11d_sqr(a60);
    const uint8_t a240 = pqc_gf256_11d_sqr(a120);
    return pqc_gf256_11d_mul(pqc_gf256_11d_mul(a240, a12), a2);
}
