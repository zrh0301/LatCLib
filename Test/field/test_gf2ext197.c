#include "gf/gf2ext.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Independent schoolbook polynomial arithmetic: one coefficient per byte,
 * long division by the defining polynomial. No production mul/square helper. */
static void reduce(pqc_gf2ext197 *z, unsigned char c[393]) {
    static const unsigned taps[4] = {0, 1, 2, 21};
    for (int i = 392; i >= 197; --i) if (c[i]) {
        c[i] = 0;
        for (unsigned j = 0; j < 4; ++j) c[i - 197 + taps[j]] ^= 1;
    }
    memset(z, 0, sizeof(*z));
    for (unsigned i = 0; i < 197; ++i) z->values[i/64] |= (uint64_t)c[i] << (i%64);
}
static void oracle(pqc_gf2ext197 *z, const pqc_gf2ext197 *a, const pqc_gf2ext197 *b) {
    unsigned char c[393] = {0};
    for (unsigned i = 0; i < 197; ++i)
        for (unsigned j = 0; j < 197; ++j)
            c[i+j] ^= (unsigned char)(((a->values[i/64] >> (i%64)) & 1) &
                                     ((b->values[j/64] >> (j%64)) & 1));
    reduce(z, c);
}
static uint64_t next(uint64_t *s) { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; return *s; }
int main(void) {
    pqc_gf2ext197 a, b, got, want, alias;
    uint64_t state = UINT64_C(0xa780ad1bba23f620);
    unsigned cases = 0;
    for (unsigned i = 0; i < 197; ++i) for (unsigned j = 0; j < 197; ++j) {
        memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
        a.values[i/64] = UINT64_C(1) << (i%64); b.values[j/64] = UINT64_C(1) << (j%64);
        unsigned char c[393] = {0}; c[i+j] = 1; reduce(&want, c);
        pqc_gf2ext197_mul(&got, &a, &b);
        if (memcmp(&got, &want, sizeof(got))) return 1;
        ++cases;
    }
    for (unsigned i = 0; i < 512; ++i) {
        for (unsigned j = 0; j < 4; ++j) { a.values[j] = next(&state); b.values[j] = next(&state); }
        if (i == 0) memset(&a, 0, sizeof(a));
        if (i == 1) memset(&a, 255, sizeof(a));
        oracle(&want, &a, &b); pqc_gf2ext197_mul(&got, &a, &b);
        if (memcmp(&got, &want, sizeof(got))) return 2;
        alias = a; pqc_gf2ext197_mul(&alias, &alias, &b);
        if (memcmp(&alias, &want, sizeof(alias))) return 3;
        alias = b; pqc_gf2ext197_mul(&alias, &a, &alias);
        if (memcmp(&alias, &want, sizeof(alias))) return 4;
        oracle(&want, &a, &a); pqc_gf2ext197_sqr(&got, &a);
        if (memcmp(&got, &want, sizeof(got))) return 5;
        alias = a; pqc_gf2ext197_sqr(&alias, &alias);
        if (memcmp(&alias, &want, sizeof(alias))) return 6;
        pqc_gf2ext197_mul(&got, &a, &a);
        if (memcmp(&got, &want, sizeof(got))) return 7;
        a.values[3] &= 31; pqc_gf2ext197_sqr(&got, &a);
        if (memcmp(&got, &want, sizeof(got))) return 8;
        ++cases;
    }
    printf("GF197 independent polynomial oracle: %u basis/dense cases, square/alias/high bits passed\n", cases);
    return 0;
}
