#ifndef PQC_NGCC_RNG_H
#define PQC_NGCC_RNG_H

#include "ngcc/drng.h"
#include "util/rand.h"

/* Per-operation compatibility stream for NGCC adapters. A supplied callback
 * is used directly. Otherwise seed the submitted DRNG from 32 OS-random bytes.
 * This preserves the adapters' stream convention, not a new RNG construction.
 * No self pointers or global state; callback state remains caller-owned. */
typedef struct {
    DRNG_ctx drng;
    pqc_rng_func callback;
    void *callback_ctx;
    unsigned initialized;
} pqc_ngcc_rng;

/* Failure clears state. NULL callback selects OS-seeded DRNG. */
int pqc_ngcc_rng_init(pqc_ngcc_rng *state, pqc_rng_func callback, void *ctx);
/* Zero bytes allow NULL out and do not advance the stream. Invalid arguments
 * leave out unchanged. A primitive failure clears the requested output. */
int pqc_ngcc_rng_bytes(pqc_ngcc_rng *state, uint8_t *out, size_t bytes);
void pqc_ngcc_rng_clear(pqc_ngcc_rng *state);

#endif
