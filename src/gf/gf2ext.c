#include "gf/gf2ext.h"

uint64_t pqc_gf2ext64_mul(uint64_t a, uint64_t b) {
    uint64_t result = 0;
    for (unsigned i = 0; i < 64; ++i) {
        result ^= a & (UINT64_C(0) - (b & 1));
        a = (a << 1) ^ (UINT64_C(0x1b) & (UINT64_C(0) - (a >> 63)));
        b >>= 1;
    }
    return result;
}

static void double160(pqc_gf2ext160 *a) {
    const uint64_t carry = UINT64_C(0) - (a->values[2] >> 31);
    a->values[2] = ((a->values[2] << 1) | (a->values[1] >> 63)) & UINT64_C(0xffffffff);
    a->values[1] = (a->values[1] << 1) | (a->values[0] >> 63);
    a->values[0] = (a->values[0] << 1) ^ (carry & UINT64_C(0x2d));
}

void pqc_gf2ext160_mul(pqc_gf2ext160 *out, const pqc_gf2ext160 *a,
                     const pqc_gf2ext160 *b) {
    pqc_gf2ext160 x = *a;
    pqc_gf2ext160 y = *b;
    pqc_gf2ext160 result = {{0, 0, 0}};
    x.values[2] &= UINT64_C(0xffffffff);
    y.values[2] &= UINT64_C(0xffffffff);
    for (unsigned bit = 0; bit < 160; ++bit) {
        const uint64_t mask = UINT64_C(0) - ((y.values[bit / 64] >> (bit % 64)) & 1);
        result.values[0] ^= x.values[0] & mask;
        result.values[1] ^= x.values[1] & mask;
        result.values[2] ^= x.values[2] & mask;
        double160(&x);
    }
    *out = result;
}

static uint64_t interleave32(uint32_t value) {
    uint64_t x = value;
    x = (x | (x << 16)) & UINT64_C(0x0000ffff0000ffff);
    x = (x | (x << 8)) & UINT64_C(0x00ff00ff00ff00ff);
    x = (x | (x << 4)) & UINT64_C(0x0f0f0f0f0f0f0f0f);
    x = (x | (x << 2)) & UINT64_C(0x3333333333333333);
    return (x | (x << 1)) & UINT64_C(0x5555555555555555);
}

void pqc_gf2ext160_sqr(pqc_gf2ext160 *out, const pqc_gf2ext160 *a) {
    /* Interleave coefficients, then fold the high half by x^160 = 0x2d.
     * The first fold has degree at most 164, so a second fold is final. */
    const uint64_t w0 = interleave32((uint32_t)a->values[0]);
    const uint64_t w1 = interleave32((uint32_t)(a->values[0] >> 32));
    const uint64_t w2 = interleave32((uint32_t)a->values[1]);
    const uint64_t w3 = interleave32((uint32_t)(a->values[1] >> 32));
    const uint64_t w4 = interleave32((uint32_t)a->values[2]);
    const uint64_t h0 = (w2 >> 32) | (w3 << 32);
    const uint64_t h1 = (w3 >> 32) | (w4 << 32);
    const uint64_t h2 = w4 >> 32;
    pqc_gf2ext160 result = {{w0 ^ h0, w1 ^ h1, (w2 & UINT64_C(0xffffffff)) ^ h2}};
    const unsigned shifts[3] = {2, 3, 5};
    for (unsigned i = 0; i < 3; ++i) {
        const unsigned s = shifts[i];
        result.values[0] ^= h0 << s;
        result.values[1] ^= (h1 << s) | (h0 >> (64-s));
        result.values[2] ^= (h2 << s) | (h1 >> (64-s));
    }
    const uint64_t high = result.values[2] >> 32;
    result.values[2] &= UINT64_C(0xffffffff);
    result.values[0] ^= high ^ (high << 2) ^ (high << 3) ^ (high << 5);
    *out = result;
}

void pqc_gf2ext160_inv(pqc_gf2ext160 *out, const pqc_gf2ext160 *a) {
    /* powers[i] = a^(2^(2^i)-1), i=0..7. Build 159=128+16+8+4+2+1. */
    pqc_gf2ext160 powers[8], result;
    powers[0] = *a;
    powers[0].values[2] &= UINT64_C(0xffffffff);
    for (unsigned i = 1; i < 8; ++i) {
        powers[i] = powers[i-1];
        for (unsigned j = 0; j < (1u << (i-1)); ++j)
            pqc_gf2ext160_sqr(&powers[i], &powers[i]);
        pqc_gf2ext160_mul(&powers[i], &powers[i], &powers[i-1]);
    }
    result = powers[7];
    for (int i = 4; i >= 0; --i) {
        for (unsigned j = 0; j < (1u << (unsigned)i); ++j)
            pqc_gf2ext160_sqr(&result, &result);
        pqc_gf2ext160_mul(&result, &result, &powers[i]);
    }
    pqc_gf2ext160_sqr(out, &result);
}

void pqc_gf2ext160_mul64(pqc_gf2ext160 *out, const pqc_gf2ext160 *a,
                       uint64_t b) {
    pqc_gf2ext160 x = *a;
    pqc_gf2ext160 result = {{0, 0, 0}};
    x.values[2] &= UINT64_C(0xffffffff);
    for (unsigned bit = 0; bit < 64; ++bit) {
        const uint64_t mask = UINT64_C(0) - (b & 1);
        result.values[0] ^= x.values[0] & mask;
        result.values[1] ^= x.values[1] & mask;
        result.values[2] ^= x.values[2] & mask;
        double160(&x);
        b >>= 1;
    }
    *out = result;
}

void pqc_gf2ext197_mul(pqc_gf2ext197 *out, const pqc_gf2ext197 *a,
                     const pqc_gf2ext197 *b) {
    pqc_gf2ext197 x = *a, y = *b, z = {{0, 0, 0, 0}};
    x.values[3] &= UINT64_C(31);
    y.values[3] &= UINT64_C(31);
    for (unsigned bit = 0; bit < 197; ++bit) {
        const uint64_t mask = UINT64_C(0) - ((y.values[bit >> 6] >> (bit & 63)) & 1);
        for (unsigned j = 0; j < 4; ++j) z.values[j] ^= x.values[j] & mask;
        const uint64_t top = UINT64_C(0) - (x.values[3] >> 4);
        x.values[3] = ((x.values[3] << 1) | (x.values[2] >> 63)) & 31;
        x.values[2] = (x.values[2] << 1) | (x.values[1] >> 63);
        x.values[1] = (x.values[1] << 1) | (x.values[0] >> 63);
        x.values[0] = (x.values[0] << 1) ^ (UINT64_C(0x200007) & top);
    }
    *out = z;
}

void pqc_gf2ext197_sqr(pqc_gf2ext197 *out, const pqc_gf2ext197 *a) {
    uint64_t w[7];
    for (unsigned i = 0; i < 3; ++i) {
        w[2*i] = interleave32((uint32_t)a->values[i]);
        w[2*i+1] = interleave32((uint32_t)(a->values[i] >> 32));
    }
    w[6] = interleave32((uint32_t)(a->values[3] & 31));
    const uint64_t h[4] = {(w[3] >> 5) | (w[4] << 59),
        (w[4] >> 5) | (w[5] << 59), (w[5] >> 5) | (w[6] << 59), w[6] >> 5};
    pqc_gf2ext197 z = {{w[0], w[1], w[2], w[3] & 31}};
    for (unsigned i = 0; i < 4; ++i) {
        z.values[i] ^= h[i] ^ (h[i] << 1) ^ (h[i] << 2) ^ (h[i] << 21);
        if (i != 0) z.values[i] ^= (h[i-1] >> 63) ^ (h[i-1] >> 62) ^ (h[i-1] >> 43);
    }
    const uint64_t high = z.values[3] >> 5;
    z.values[3] &= 31;
    z.values[0] ^= high ^ (high << 1) ^ (high << 2) ^ (high << 21);
    *out = z;
}
