#ifndef PQC_NGCC_HASH_STREAM_H
#define PQC_NGCC_HASH_STREAM_H
#include "sym/sm3.h"
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Byte-aligned streaming view of the ICCS pseudohash(512) submission mapper.
 * This preserves that placeholder's bytes; it is not a new hash design or an
 * independent 256-bit security claim. No domain separator is added here.
 *
 * init/update/final return 0 on success and -1 on error. State is caller-owned,
 * contains sensitive material, and may be copied by value after init. final
 * reads a snapshot: the prefix remains usable for final or further update.
 * Input, output and state must be disjoint. NULL input is allowed at length 0.
 * Invalid arguments leave state/output unchanged. Primitive failures preserve
 * state; final clears all 64 output bytes on a primitive failure. Clear when
 * finished and reinitialize before reuse. No allocation or global mutation.
 * The bound accounts for the HMAC's 64-byte pad and two-byte prefix. */
#define PQC_NGCC_HASH512_MAX_INPUT_BYTES (UINT64_MAX / UINT64_C(8) - UINT64_C(66))
typedef struct {
    sm3_ctx plain;
    sm3_ctx inner;
    uint64_t input_bytes;
    unsigned initialized;
} pqc_ngcc_hash512;

int pqc_ngcc_hash512_init(pqc_ngcc_hash512 *state);
int pqc_ngcc_hash512_update(pqc_ngcc_hash512 *state, const void *input, size_t len);
int pqc_ngcc_hash512_final(const pqc_ngcc_hash512 *state, uint8_t out[64]);
void pqc_ngcc_hash512_clear(pqc_ngcc_hash512 *state);
#ifdef __cplusplus
}
#endif
#endif
