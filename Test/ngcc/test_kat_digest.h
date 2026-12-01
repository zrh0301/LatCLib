/* Test-only manifest hashing, adapted from ngcc-harness/api/ngcc_kat.c
 * commit 12facd9ffd2909f546b04cef427d425f5d615043. It checks the published
 * SHA-256 of complete KAT transcripts, without a Python/OpenSSL dependency. */
#ifndef PQC_TEST_KAT_DIGEST_H
#define PQC_TEST_KAT_DIGEST_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } pqc_test_sha256_t;
static const uint32_t pqc_test_k256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
#define PQC_TEST_ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
static void pqc_test_sha256_block(pqc_test_sha256_t *c, const unsigned char *p)
{
    uint32_t w[64], a, b, cc, d, e, f, g, h;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = PQC_TEST_ROR(w[i-15],7) ^ PQC_TEST_ROR(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = PQC_TEST_ROR(w[i-2],17) ^ PQC_TEST_ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (PQC_TEST_ROR(e,6) ^ PQC_TEST_ROR(e,11) ^ PQC_TEST_ROR(e,25)) + ((e & f) ^ (~e & g)) + pqc_test_k256[i] + w[i];
        uint32_t t2 = (PQC_TEST_ROR(a,2) ^ PQC_TEST_ROR(a,13) ^ PQC_TEST_ROR(a,22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
static void pqc_test_sha256_init(pqc_test_sha256_t *c)
{
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}
static void pqc_test_sha256_update(pqc_test_sha256_t *c, const void *data, size_t len)
{
    const unsigned char *p = data;
    c->len += len;
    while (len) {
        size_t k = 64 - c->n; if (k > len) k = len;
        memcpy(c->buf + c->n, p, k); c->n += k; p += k; len -= k;
        if (c->n == 64) { pqc_test_sha256_block(c, c->buf); c->n = 0; }
    }
}
static void pqc_test_sha256_final(pqc_test_sha256_t *c, char hex[65])
{
    unsigned char pad[72] = {0x80}; uint64_t bits = c->len * 8;
    size_t padlen = (c->n < 56) ? 56 - c->n : 120 - c->n;
    for (int i = 0; i < 8; i++) pad[padlen + i] = (unsigned char)(bits >> (56 - 8 * i));
    pqc_test_sha256_update(c, pad, padlen + 8);
    for (int i = 0; i < 8; i++) sprintf(hex + 8 * i, "%08x", c->h[i]);
}


#undef PQC_TEST_ROR

static int pqc_test_sha256_selftest(void)
{
    static const char *const messages[] = {"", "abc",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"};
    static const char *const expected[] = {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"};
    char hex[65];
    pqc_test_sha256_t ctx;
    for (size_t i = 0; i < 3; ++i) {
        pqc_test_sha256_init(&ctx);
        /* Byte updates independently exercise the streaming path. */
        for (size_t j = 0; j < strlen(messages[i]); ++j)
            pqc_test_sha256_update(&ctx, messages[i] + j, 1);
        pqc_test_sha256_final(&ctx, hex);
        if (strcmp(hex, expected[i]) != 0)
            return 1;
    }
    unsigned char block[1000];
    memset(block, 'a', sizeof(block));
    pqc_test_sha256_init(&ctx);
    for (size_t i = 0; i < 1000; ++i)
        pqc_test_sha256_update(&ctx, block, sizeof(block));
    pqc_test_sha256_final(&ctx, hex);
    return strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") != 0;
}

static int pqc_test_kat_len_line(const char *line, size_t n)
{
    const char *eq = memchr(line, '=', n);
    if (eq == NULL)
        return 0;
    size_t k = (size_t)(eq - line);
    while (k && line[k - 1] == ' ')
        --k;
    return k >= 4 && memcmp(line + k - 4, "_Len", 4) == 0;
}

/* Same canonical form as the pinned manifest: strip trailing CR/space/tab,
 * omit empty lines, append LF. nolen omits complete X_Len = ... lines. */
static int pqc_test_kat_digest(FILE *stream, int nolen, char hex[65])
{
    if (stream == NULL || hex == NULL || fseek(stream, 0, SEEK_SET) != 0)
        return 1;
    pqc_test_sha256_t ctx;
    pqc_test_sha256_init(&ctx);
    size_t capacity = 256, length = 0;
    char *line = malloc(capacity);
    if (line == NULL)
        return 1;
    for (;;) {
        int ch = fgetc(stream);
        if (ch == '\n' || ch == EOF) {
            while (length && (line[length - 1] == '\r' ||
                   line[length - 1] == ' ' || line[length - 1] == '\t'))
                --length;
            if (length && !(nolen && pqc_test_kat_len_line(line, length))) {
                pqc_test_sha256_update(&ctx, line, length);
                pqc_test_sha256_update(&ctx, "\n", 1);
            }
            length = 0;
            if (ch == EOF)
                break;
        } else {
            if (length == capacity) {
                if (capacity > SIZE_MAX / 2) {
                    free(line);
                    return 1;
                }
                char *grown = realloc(line, capacity * 2);
                if (grown == NULL) {
                    free(line);
                    return 1;
                }
                line = grown;
                capacity *= 2;
            }
            line[length++] = (char)ch;
        }
    }
    free(line);
    if (ferror(stream))
        return 1;
    pqc_test_sha256_final(&ctx, hex);
    return 0;
}
#endif
