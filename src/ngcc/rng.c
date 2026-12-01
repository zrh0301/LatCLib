#include "ngcc/rng.h"
#include "util/secure_clear.h"
#include <limits.h>

void pqc_ngcc_rng_clear(pqc_ngcc_rng *state)
{
    if (state != NULL) pqc_secure_clear(state, sizeof(*state));
}

int pqc_ngcc_rng_init(pqc_ngcc_rng *state, pqc_rng_func callback, void *ctx)
{
    if (state == NULL) return -1;
    pqc_ngcc_rng_clear(state);
    if (callback != NULL) {
        state->callback = callback;
        state->callback_ctx = ctx;
    } else {
        uint8_t seed[32];
        int rc = pqc_randombytes(seed, sizeof(seed), NULL, NULL);
        if (rc == 0) rc = init_random_number(&state->drng, seed, sizeof(seed));
        pqc_secure_clear(seed, sizeof(seed));
        if (rc != 0) {
            pqc_ngcc_rng_clear(state);
            return -1;
        }
    }
    state->initialized = 1;
    return 0;
}

int pqc_ngcc_rng_bytes(pqc_ngcc_rng *state, uint8_t *out, size_t bytes)
{
    if (state == NULL || state->initialized != 1 ||
        (out == NULL && bytes != 0) || bytes > ULLONG_MAX / 8) return -1;
    if (bytes == 0) return 0;
    int rc = state->callback != NULL
        ? pqc_randombytes(out, bytes, state->callback, state->callback_ctx)
        : get_random_number(&state->drng, out, (unsigned long long)bytes * 8);
    if (rc != 0) pqc_secure_clear(out, bytes);
    return rc == 0 ? 0 : -1;
}
