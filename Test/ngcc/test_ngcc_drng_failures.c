/* Every allocation in the actual seed derivation is fault-injected. The
 * unchanged-context check catches the old swallowed SM3_df failures without
 * depending on undefined output values or an operating-system OOM event. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ngcc/drng.h"

static unsigned calls, fail_at, live;
static void *fault_malloc(size_t size) {
    ++calls;
    if (calls == fail_at) return NULL;
    void *p = malloc(size);
    if (p != NULL) ++live;
    return p;
}
static void fault_free(void *p) {
    if (p != NULL) --live;
    free(p);
}

#define malloc fault_malloc
#define free fault_free
#ifndef PQC_DRNG_REFERENCE_SOURCE
#define PQC_DRNG_REFERENCE_SOURCE "../../src/ngcc/drng.c"
#endif
#include PQC_DRNG_REFERENCE_SOURCE
#undef malloc
#undef free

#define CHECK(x, message) do { if (!(x)) { \
    fprintf(stderr, "DRNG: %s\n", message); return 1; \
} } while (0)

static int allocation_failures(void) {
    unsigned char seed[64], output[33], control[33];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (unsigned char)i;
    DRNG_ctx original, current, expected;
    calls = fail_at = 0;
    CHECK(init_random_number(&original, seed, sizeof(seed)) == 0,
          "normal 64-byte seed failed");
    unsigned count = calls;
    CHECK(count > 1 && live == 0, "invalid allocation baseline");
    for (unsigned i = 1; i <= count; ++i) {
        current = original;
        calls = 0; fail_at = i;
        int status = init_random_number(&current, seed, sizeof(seed));
        CHECK(status != 0, "seed derivation failure reported success");
        CHECK(live == 0, "allocation failure leaked memory");
        CHECK(memcmp(&current, &original, sizeof(current)) == 0,
              "failed initialization changed generator state");
        expected = original;
        CHECK(get_random_number(&current, output, sizeof(output) * 8) == 0 &&
              get_random_number(&expected, control, sizeof(control) * 8) == 0,
              "generation after rejected reinitialization failed");
        CHECK(memcmp(output, control, sizeof(output)) == 0,
              "failed reinitialization changed the random stream");
    }
    calls = fail_at = 0;
    CHECK(init_random_number(&current, seed, sizeof(seed)) == 0,
          "recovery after injected failures failed");
    CHECK(memcmp(&current, &original, sizeof(current)) == 0,
          "successful derivation changed");
    printf("DRNG: all %u allocation failure sites rejected without state change\n", count);
    return 0;
}

static int invalid_lengths(void) {
    DRNG_ctx ctx = {{0}, {0}, {0}}, saved = ctx;
    unsigned char byte = 0;
    calls = 0; fail_at = 1;
    CHECK(init_random_number(&ctx, &byte, ULLONG_MAX) != 0,
          "overflowing seed length accepted");
    CHECK(calls == 0 && memcmp(&ctx, &saved, sizeof(ctx)) == 0,
          "overflowing seed length reached allocation or changed state");
    CHECK(init_random_number(NULL, &byte, 1) != 0, "NULL context accepted");
    CHECK(init_random_number(&ctx, NULL, 1) != 0, "NULL seed accepted");
    CHECK(get_random_number(&ctx, NULL, 1) != 0, "NULL output accepted");
    CHECK(get_random_number(NULL, &byte, 1) != 0, "NULL generator accepted");
    CHECK(get_random_number(&ctx, NULL, 0) == 0 &&
          memcmp(&ctx, &saved, sizeof(ctx)) == 0, "empty request changed state");
    puts("DRNG: invalid-input regression passed");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "faults") == 0) return allocation_failures();
    if (argc == 2 && strcmp(argv[1], "lengths") == 0) return invalid_lengths();
    return allocation_failures() || invalid_lengths();
}
