/* Compile the actual auxiliary source with a private allocator so failure
 * injection works on both MinGW and ELF without linker --wrap support. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t allocation_calls, fail_at, live_count;
static int reject_allocations, allocator_error;
static void *live[16];

static void *tracked_malloc(size_t size)
{
    ++allocation_calls;
    if (reject_allocations || allocation_calls == fail_at)
        return NULL;
    void *ptr = malloc(size);
    if (ptr != NULL) {
        for (size_t i = 0; i < sizeof(live) / sizeof(live[0]); ++i) {
            if (live[i] == NULL) {
                live[i] = ptr;
                ++live_count;
                return ptr;
            }
        }
        allocator_error = 1;
        free(ptr);
        return NULL;
    }
    return ptr;
}

static void tracked_free(void *ptr)
{
    if (ptr == NULL)
        return;
    for (size_t i = 0; i < sizeof(live) / sizeof(live[0]); ++i) {
        if (live[i] == ptr) {
            live[i] = NULL;
            --live_count;
            free(ptr);
            return;
        }
    }
    allocator_error = 1;
}

#define malloc tracked_malloc
#define free tracked_free
#define pqc_ngcc_sm3_bit tested_sm3_bit
#define sm3hash tested_sm3hash
#define pseudohash tested_pseudohash
#define pseudoXOF tested_pseudoXOF
#ifndef PQC_AUX_SOURCE
#define PQC_AUX_SOURCE "../../src/ngcc/auxfunc.c"
#endif
#include PQC_AUX_SOURCE
#undef malloc
#undef free
#undef pqc_ngcc_sm3_bit
#undef sm3hash
#undef pseudohash
#undef pseudoXOF

static void reset_allocator(size_t failure)
{
    /* Also frees allocations leaked by an old implementation under test. */
    for (size_t i = 0; i < sizeof(live) / sizeof(live[0]); ++i) {
        free(live[i]);
        live[i] = NULL;
    }
    live_count = 0;
    allocation_calls = 0;
    allocator_error = 0;
    reject_allocations = 0;
    fail_at = failure;
}

static int invoke(unsigned variant, unsigned long long input_bits, uint8_t *output)
{
    static const uint8_t input[] = {0x61, 0x62, 0x63};
    if (variant == 0)
        return tested_pseudoXOF(513, input, input_bits, output);
    return tested_pseudohash((int)variant, input, input_bits, output);
}

static int fault_regression(void)
{
    const unsigned variants[] = {512, 768, 1024, 0};
    const size_t expected_calls[] = {3, 4, 6, 2};
    uint8_t expected[128], output[128], untouched[128];
    int failed = 0;
    memset(untouched, 0xa5, sizeof(untouched));
    for (size_t v = 0; v < sizeof(variants) / sizeof(variants[0]); ++v) {
        /* Exercise aligned and bit-oriented hash paths with real inputs. */
        for (unsigned bits = 23; bits <= 24; ++bits) {
            reset_allocator(0);
            memset(expected, 0xa5, sizeof(expected));
            if (invoke(variants[v], bits, expected) != 0 || live_count != 0 ||
                allocator_error || allocation_calls != expected_calls[v]) {
                fprintf(stderr, "aux baseline failed: variant=%u bits=%u\n", variants[v], bits);
                reset_allocator(0);
                return 1;
            }
            for (size_t nth = 1; nth <= expected_calls[v]; ++nth) {
                reset_allocator(nth);
                memcpy(output, untouched, sizeof(output));
                int rc = invoke(variants[v], bits, output);
                if (rc == 0 || live_count != 0 || allocator_error ||
                    memcmp(output, untouched, sizeof(output)) != 0) {
                    fprintf(stderr, "aux allocation failure leaked/changed output: variant=%u bits=%u malloc=%zu live=%zu\n",
                            variants[v], bits, nth, live_count);
                    failed = 1;
                }
            }
            reset_allocator(0);
            memset(output, 0xa5, sizeof(output));
            if (invoke(variants[v], bits, output) != 0 || live_count != 0 ||
                allocator_error || memcmp(output, expected, sizeof(output)) != 0)
                failed = 1;
        }
    }
    reset_allocator(0);
    if (!failed)
        puts("NGCC auxiliary faults: all 30 allocation failures released their buffers");
    return failed;
}

static int check_rejected(int rc, const uint8_t *output, const char *label)
{
    uint8_t untouched[128];
    memset(untouched, 0xa5, sizeof(untouched));
    if (rc == 0 || allocation_calls != 0 || live_count != 0 || allocator_error ||
        memcmp(output, untouched, sizeof(untouched)) != 0) {
        fprintf(stderr, "aux invalid input not rejected before allocation: %s (calls=%zu)\n",
                label, allocation_calls);
        reset_allocator(0);
        return 1;
    }
    return 0;
}

static int length_regression(void)
{
    uint8_t input = 0, output[128];
    const unsigned long long bad_hash_bits[] = {ULLONG_MAX, ULLONG_MAX - 16, ULLONG_MAX - 527};
    const unsigned long long bad_xof_bits[] = {ULLONG_MAX, ULLONG_MAX - 31};
    const unsigned long long bad_outputs[] = {(1ULL << 40) - 256, ULLONG_MAX};
    memset(output, 0xa5, sizeof(output));
    for (size_t i = 0; i < sizeof(bad_hash_bits) / sizeof(bad_hash_bits[0]); ++i) {
        reset_allocator(0);
        reject_allocations = 1; /* Old source cannot access our tiny buffer. */
        if (check_rejected(tested_pseudohash(512, &input, bad_hash_bits[i], output),
                           output, "pseudohash prefix overflow"))
            return 1;
    }
    for (size_t i = 0; i < sizeof(bad_xof_bits) / sizeof(bad_xof_bits[0]); ++i) {
        reset_allocator(0);
        reject_allocations = 1;
        if (check_rejected(tested_pseudoXOF(256, &input, bad_xof_bits[i], output),
                           output, "XOF counter overflow"))
            return 1;
    }
    for (size_t i = 0; i < sizeof(bad_outputs) / sizeof(bad_outputs[0]); ++i) {
        reset_allocator(0);
        reject_allocations = 1;
        if (check_rejected(tested_pseudoXOF(bad_outputs[i], &input, 8, output),
                           output, "XOF output range"))
            return 1;
    }
#if SIZE_MAX < ULLONG_MAX / 8
    const unsigned long long too_many_bits = ((unsigned long long)SIZE_MAX + 1) * 8;
    reset_allocator(0);
    reject_allocations = 1;
    if (check_rejected(tested_pseudohash(512, &input, too_many_bits, output),
                       output, "size_t input conversion") ||
        check_rejected(tested_pseudoXOF(256, &input, too_many_bits, output),
                       output, "size_t XOF input conversion") ||
        check_rejected(tested_sm3hash(256, &input, too_many_bits, output),
                       output, "size_t SM3 input conversion"))
        return 1;
#endif
    reset_allocator(0);
    if (check_rejected(tested_sm3hash(256, NULL, 8, output), output, "NULL SM3 input") ||
        check_rejected(tested_pseudohash(512, NULL, 8, output), output, "NULL hash input") ||
        check_rejected(tested_pseudoXOF(256, NULL, 8, output), output, "NULL XOF input"))
        return 1;
    if (tested_pseudoXOF(0, NULL, 0, NULL) != 0 || allocation_calls != 0)
        return 1;
    reset_allocator(0);
    if (tested_sm3hash(256, NULL, 0, output) != 0 ||
        tested_pseudohash(1024, NULL, 0, output) != 0 ||
        tested_pseudoXOF(513, NULL, 0, output) != 0 || live_count != 0)
        return 1;
    reset_allocator(0);
    puts("NGCC auxiliary invalid-length and empty-input regression passed");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "faults") != 0 &&
                    strcmp(argv[1], "lengths") != 0)) {
        fprintf(stderr, "usage: %s [faults|lengths]\n", argv[0]);
        return 2;
    }
    if ((argc == 1 || strcmp(argv[1], "faults") == 0) && fault_regression())
        return 1;
    if ((argc == 1 || strcmp(argv[1], "lengths") == 0) && length_regression())
        return 1;
    return 0;
}
