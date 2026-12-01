/* Compile the real hash implementation with controlled allocator and hash
 * failures. This exercises error paths without huge allocations or UB. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ngcc/auxfunc.h"

static unsigned allocation_calls;
static int reject_allocations;
static int hash_result;

static void *test_malloc(size_t size)
{
    ++allocation_calls;
    return reject_allocations ? NULL : malloc(size);
}

static int test_sm3hash(int bits, const unsigned char *msg,
                       unsigned long long length, unsigned char *out)
{
    (void)msg;
    (void)length;
    if (hash_result == 0)
        memset(out, 0x42, (size_t)bits / 8);
    return hash_result;
}

static int test_pseudoXOF(unsigned long long bits, const unsigned char *msg,
                        unsigned long long length, unsigned char *out)
{
    (void)msg;
    (void)length;
    if (hash_result == 0)
        memset(out, 0x42, (size_t)bits / 8);
    return hash_result;
}

#define malloc test_malloc
#define sm3hash test_sm3hash
#define pseudoXOF test_pseudoXOF
#ifndef PQC_FLEXTREE_HASH_SOURCE
#define PQC_FLEXTREE_HASH_SOURCE "../../alg/ngcc_flextree/reference/hash.c"
#endif
#include PQC_FLEXTREE_HASH_SOURCE
#undef malloc
#undef sm3hash
#undef pseudoXOF
#include "../../alg/ngcc_flextree/reference/address.c"

static int test_hash_errors(void)
{
    unsigned char seed[SPX_N] = {0}, pk[SPX_PK_BYTES] = {0};
    unsigned char randomizer[SPX_N], digest[SPX_PORS_FP_MSG_BYTES];
    const unsigned char message[] = {1, 2, 3};
    uint64_t tree = 123;
    uint32_t leaf = 456;
    memset(randomizer, 0xa5, sizeof(randomizer));
    memset(digest, 0xa5, sizeof(digest));

    hash_result = -17; /* Caller must normalize every nonzero error. */
    int failed = gen_message_random(randomizer, seed, seed, message,
                                    sizeof(message), NULL) != -1;
    failed |= hash_message(digest, &tree, &leaf, seed, pk, message,
                            sizeof(message), NULL) != -1;
    failed |= tree != 123 || leaf != 456;
    for (size_t i = 0; i < sizeof(randomizer); ++i)
        failed |= randomizer[i] != 0xa5;
    for (size_t i = 0; i < sizeof(digest); ++i)
        failed |= digest[i] != 0xa5;

    /* Successful calls remain supported, including the empty message. */
    hash_result = 0;
    failed |= gen_message_random(randomizer, seed, seed, NULL, 0, NULL) != 0;
    failed |= hash_message(digest, &tree, &leaf, seed, pk, NULL, 0, NULL) != 0;
    puts(failed ? "FAIL: FlexTree hash errors escaped" :
                  "PASS: FlexTree propagates hash errors");
    return failed;
}

static int test_length_overflow(void)
{
    unsigned char seed[SPX_N] = {0}, pk[SPX_PK_BYTES] = {0};
    unsigned char randomizer[SPX_N], digest[SPX_PORS_FP_MSG_BYTES];
    const unsigned char message = 0;
    uint64_t tree;
    uint32_t leaf;
    const unsigned long long lengths[] = {
        ULLONG_MAX, ULLONG_MAX - 2 * SPX_N + 1,
        ULLONG_MAX / 8, ULLONG_MAX / 8 - 2 * SPX_N + 1
    };
    int failed = 0;
    reject_allocations = 1;
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        allocation_calls = 0;
        failed |= gen_message_random(randomizer, seed, seed, &message,
                                     lengths[i], NULL) != -1;
        failed |= allocation_calls != 0;
        allocation_calls = 0;
        failed |= hash_message(digest, &tree, &leaf, seed, pk, &message,
                                lengths[i], NULL) != -1;
        failed |= allocation_calls != 0;
    }
    reject_allocations = 0;
    puts(failed ? "FAIL: FlexTree reached allocation with overflowing length" :
                  "PASS: FlexTree rejects overflowing lengths before allocation");
    return failed;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "hash") == 0)
        return test_hash_errors() != 0;
    if (argc == 2 && strcmp(argv[1], "length") == 0)
        return test_length_overflow() != 0;
    int failed = test_hash_errors();
    failed |= test_length_overflow();
    return failed != 0;
}
