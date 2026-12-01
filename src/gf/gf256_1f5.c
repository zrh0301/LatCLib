#include "gf/gf256_1f5.h"

uint8_t pqc_gf256_1f5_mul(uint8_t a, uint8_t b) {
    uint8_t result = 0;
    for (unsigned i = 0; i < 8; ++i) {
        result ^= a & (uint8_t)(0u - (b & 1u));
        a = (uint8_t)((unsigned)a << 1) ^ (UINT8_C(0xf5) & (uint8_t)(0u - (a >> 7)));
        b >>= 1;
    }
    return result;
}

uint8_t pqc_gf256_1f5_sqr(uint8_t a) {
    return pqc_gf256_1f5_mul(a, a);
}

uint8_t pqc_gf256_1f5_inv(uint8_t a) {
    const uint8_t a2 = pqc_gf256_1f5_sqr(a);
    const uint8_t a3 = pqc_gf256_1f5_mul(a, a2);
    const uint8_t a5 = pqc_gf256_1f5_mul(a3, a2);
    const uint8_t a7 = pqc_gf256_1f5_mul(a5, a2);
    const uint8_t a14 = pqc_gf256_1f5_sqr(a7);
    const uint8_t a28 = pqc_gf256_1f5_sqr(a14);
    const uint8_t a56 = pqc_gf256_1f5_sqr(a28);
    const uint8_t a63 = pqc_gf256_1f5_mul(a56, a7);
    const uint8_t a126 = pqc_gf256_1f5_sqr(a63);
    const uint8_t a252 = pqc_gf256_1f5_sqr(a126);
    return pqc_gf256_1f5_mul(a252, a2);
}
