/* FIPS 197 / SP 800-38A vectors, plus operation under malloc failure.
 * Link --wrap=malloc so no public AES entry point may depend on the heap. */
#include "sym/aes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int deny_alloc;
static unsigned alloc_calls;
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n)
{
    if (deny_alloc) { ++alloc_calls; return NULL; }
    return __real_malloc(n);
}

static const uint8_t key128[16] = {
    0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
};
static const uint8_t plain[64] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
    0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
    0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
    0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
};
static const uint8_t cipher[64] = {
    0x3a,0xd7,0x7b,0xb4,0x0d,0x7a,0x36,0x60,0xa8,0x9e,0xca,0xf3,0x24,0x66,0xef,0x97,
    0xf5,0xd3,0xd5,0x85,0x03,0xb9,0x69,0x9d,0xe7,0x85,0x89,0x5a,0x96,0xfd,0xba,0xaf,
    0x43,0xb1,0xcd,0x7f,0x59,0x8e,0xce,0x23,0x88,0x1b,0x00,0xe3,0xed,0x03,0x06,0x88,
    0x7b,0x0c,0x78,0x5e,0x27,0xe8,0xad,0x3f,0x82,0x23,0x20,0x71,0x04,0x72,0x5d,0xd4
};
static const uint8_t key256[32] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
};
static const uint8_t plain256[16] = {
    0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
};
static const uint8_t cipher256[16] = {
    0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
};

int main(int argc, char **argv)
{
    uint8_t out[96], counters[80] = {0}, stream[80];
    int failed = 0;
    deny_alloc = !(argc == 3 && !strcmp(argv[2], "allow"));
    if (argc >= 2) {
        /* The old implementation crashes here when its allocation is denied. */
        if (!strcmp(argv[1], "ecb128")) {
            AES128_ECB(key128, plain, out, 64);
            failed |= memcmp(out, cipher, 64) != 0;
        } else if (!strcmp(argv[1], "ecb256")) {
            AES256_ECB(key256, plain256, out);
            failed |= memcmp(out, cipher256, 16) != 0;
        }
        else if (!strcmp(argv[1], "ctr128")) AES128_CTR(out, 65, key128, 16);
        else return 2;
    } else {
        AES128_ECB(key128, plain, out + 1, 64);
        failed |= memcmp(out + 1, cipher, 64) != 0;
        memcpy(out + 1, plain, 64);
        AES128_ECB(key128, out + 1, out + 1, 64);
        failed |= memcmp(out + 1, cipher, 64) != 0;
        AES256_ECB(key256, plain256, out + 1);
        failed |= memcmp(out + 1, cipher256, 16) != 0;
        memcpy(out + 1, plain256, 16);
        AES256_ECB(key256, out + 1, out + 1);
        failed |= memcmp(out + 1, cipher256, 16) != 0;
        for (unsigned i = 0; i < 5; ++i) counters[16*i+15] = (uint8_t)i;
        AES128_ECB(key128, counters, stream, sizeof(stream));
        const size_t lengths[] = {0,1,15,16,17,63,64,65,80};
        for (size_t i = 0; i < sizeof(lengths)/sizeof(lengths[0]); ++i) {
            memset(out, 0xa5, sizeof(out));
            failed |= AES128_CTR(out + 1, lengths[i], key128, 16) != (int)lengths[i];
            failed |= memcmp(out + 1, stream, lengths[i]) != 0;
            failed |= out[0] != 0xa5 || out[1+lengths[i]] != 0xa5;
        }
    }
    deny_alloc = 0;
    failed |= alloc_calls != 0;
    printf("%s AES known vectors, unaligned/in-place blocks, CTR boundaries; malloc calls=%u\n",
           failed ? "FAIL" : "PASS", alloc_calls);
    return failed ? 1 : 0;
}
