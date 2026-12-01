#include "gf/gf2ext.h"
#include <stdio.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); return 1; } } while (0)

/* Independent carryless schoolbook product, then long division. This uses
 * individual binary coefficients, not the implementation's shift-and-reduce
 * recurrence or its limb representation. */
static void oracle(uint64_t out[3], const uint64_t a[3], const uint64_t b[3],
                   unsigned degree, unsigned modulus) {
    unsigned char p[320] = {0};
    for (unsigned i = 0; i < degree; ++i)
        for (unsigned j = 0; j < degree; ++j)
            p[i + j] ^= (unsigned char)(((a[i / 64] >> (i % 64)) & 1) &
                                       ((b[j / 64] >> (j % 64)) & 1));
    for (unsigned i = 2 * degree - 1; i-- > degree;) {
        if (!p[i]) continue;
        p[i] = 0;
        for (unsigned j = 0; j < 8; ++j)
            p[i - degree + j] ^= (unsigned char)((modulus >> j) & 1);
    }
    memset(out, 0, 3 * sizeof(*out));
    for (unsigned i = 0; i < degree; ++i)
        out[i / 64] |= (uint64_t)p[i] << (i % 64);
}

static uint64_t next_word(uint64_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

int main(void) {
    uint64_t seed = UINT64_C(0x72a91435e6c8bd0f);
    uint64_t expected[3];
    for (unsigned i = 0; i < 64; ++i) {
        for (unsigned j = 0; j < 64; ++j) {
            const uint64_t a[3] = {UINT64_C(1) << i, 0, 0};
            const uint64_t b[3] = {UINT64_C(1) << j, 0, 0};
            oracle(expected, a, b, 64, 0x1b);
            CHECK(pqc_gf2ext64_mul(a[0], b[0]) == expected[0]);
        }
    }
    for (unsigned i = 0; i < 160; ++i) {
        for (unsigned j = 0; j < 160; ++j) {
            pqc_gf2ext160 a = {{0, 0, 0}}, b = {{0, 0, 0}}, out;
            a.values[i / 64] = UINT64_C(1) << (i % 64);
            b.values[j / 64] = UINT64_C(1) << (j % 64);
            oracle(expected, a.values, b.values, 160, 0x2d);
            pqc_gf2ext160_mul(&out, &a, &b);
            CHECK(memcmp(out.values, expected, sizeof(expected)) == 0);
        }
    }
    for (unsigned i = 0; i < 1024; ++i) {
        pqc_gf2ext160 a, b, out, alias, canonical;
        for (unsigned j = 0; j < 3; ++j) {
            a.values[j] = next_word(&seed);
            b.values[j] = next_word(&seed);
        }
        if (i == 0) memset(&a, 0, sizeof(a));
        if (i == 1) memset(&a, 0xff, sizeof(a));
        if (i == 2) { memset(&a, 0, sizeof(a)); a.values[0] = 1; }
        oracle(expected, a.values, b.values, 64, 0x1b);
        CHECK(pqc_gf2ext64_mul(a.values[0], b.values[0]) == expected[0]);
        oracle(expected, a.values, b.values, 160, 0x2d);
        pqc_gf2ext160_mul(&out, &a, &b);
        CHECK(memcmp(out.values, expected, sizeof(expected)) == 0);
        alias = a; pqc_gf2ext160_mul(&alias, &alias, &b);
        CHECK(memcmp(&alias, &out, sizeof(out)) == 0);
        alias = b; pqc_gf2ext160_mul(&alias, &a, &alias);
        CHECK(memcmp(&alias, &out, sizeof(out)) == 0);
        canonical = a; canonical.values[2] &= UINT64_C(0xffffffff);
        pqc_gf2ext160_mul(&alias, &canonical, &b);
        CHECK(memcmp(&alias, &out, sizeof(out)) == 0);
        oracle(expected, a.values, a.values, 160, 0x2d);
        alias = a; pqc_gf2ext160_sqr(&alias, &alias);
        CHECK(memcmp(alias.values, expected, sizeof(expected)) == 0);
        alias = a; pqc_gf2ext160_mul(&alias, &alias, &alias);
        CHECK(memcmp(alias.values, expected, sizeof(expected)) == 0);
        b.values[1] = b.values[2] = 0;
        oracle(expected, a.values, b.values, 160, 0x2d);
        alias = a; pqc_gf2ext160_mul64(&alias, &alias, b.values[0]);
        CHECK(memcmp(alias.values, expected, sizeof(expected)) == 0);
    }
    puts("GF(2^64/160): all basis products, 1024 dense cases, square, low-word, tail and alias checks passed");
    return 0;
}
