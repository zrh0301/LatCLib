#include "ngcc/hash_stream.h"
#include "util/secure_clear.h"
#include <string.h>

/* ICCS key = SM3("3.14159265358979") || SM3("2.71828182845904"). */
static const uint8_t key[64] = {
    0x53,0x07,0xf6,0xd5,0xeb,0x6a,0x3c,0xed,0x3d,0x24,0xc5,0x3c,0xc9,0xc8,0x2c,0xce,
    0x2f,0x89,0x36,0x39,0x70,0x23,0xf0,0x69,0x5c,0x26,0xc8,0x0c,0x1a,0xb1,0x82,0xa7,
    0x1d,0xb0,0x2b,0xa9,0x2f,0x54,0x40,0x18,0x11,0x5a,0x96,0xe7,0x19,0x66,0x2c,0xa3,
    0x2b,0x7c,0x7e,0xfc,0x0a,0x6d,0x24,0x82,0x15,0x07,0x66,0xba,0x6f,0x65,0x5b,0x8e
};
static const uint8_t header[2] = {2, 0};

int pqc_ngcc_hash512_init(pqc_ngcc_hash512 *state) {
    if (!state) return -1;
    pqc_ngcc_hash512 local;
    uint8_t pad[64];
    memset(&local, 0, sizeof(local));
    for (size_t i = 0; i < sizeof(pad); ++i) pad[i] = key[i] ^ 0x36;
    const int ok = sm3_init(&local.plain) == 1 && sm3_init(&local.inner) == 1 &&
        sm3_update(&local.inner, pad, sizeof(pad)) == 1 &&
        sm3_update(&local.inner, header, sizeof(header)) == 1;
    if (ok) { local.initialized = 1; *state = local; }
    pqc_secure_clear(&local, sizeof(local));
    pqc_secure_clear(pad, sizeof(pad));
    return ok ? 0 : -1;
}

int pqc_ngcc_hash512_update(pqc_ngcc_hash512 *state, const void *input, size_t len) {
    if (!state || state->initialized != 1 || (!input && len) ||
        state->input_bytes > PQC_NGCC_HASH512_MAX_INPUT_BYTES ||
        len > PQC_NGCC_HASH512_MAX_INPUT_BYTES - state->input_bytes) return -1;
    pqc_ngcc_hash512 local = *state;
    const int ok = sm3_update(&local.plain, input, len) == 1 &&
                   sm3_update(&local.inner, input, len) == 1;
    if (ok) { local.input_bytes += len; *state = local; }
    pqc_secure_clear(&local, sizeof(local));
    return ok ? 0 : -1;
}

int pqc_ngcc_hash512_final(const pqc_ngcc_hash512 *state, uint8_t out[64]) {
    if (!state || !out || state->initialized != 1 ||
        state->input_bytes > PQC_NGCC_HASH512_MAX_INPUT_BYTES) return -1;
    sm3_ctx hash = state->inner;
    uint8_t inner[32], k1[32], pad[64], digest[64];
    for (size_t i = 0; i < sizeof(pad); ++i) pad[i] = key[i] ^ 0x5c;
    int ok = sm3_final(inner, &hash) == 1 && sm3_init(&hash) == 1 &&
        sm3_update(&hash, pad, sizeof(pad)) == 1 &&
        sm3_update(&hash, inner, sizeof(inner)) == 1 && sm3_final(k1, &hash) == 1;
    hash = state->plain;
    ok = ok && sm3_update(&hash, header, sizeof(header)) == 1 &&
        sm3_final(digest, &hash) == 1 && sm3_init(&hash) == 1 &&
        sm3_update(&hash, k1, sizeof(k1)) == 1 &&
        sm3_update(&hash, digest, 32) == 1 && sm3_final(digest + 32, &hash) == 1;
    if (ok) memcpy(out, digest, sizeof(digest));
    else pqc_secure_clear(out, sizeof(digest));
    pqc_secure_clear(&hash, sizeof(hash));
    pqc_secure_clear(inner, sizeof(inner));
    pqc_secure_clear(k1, sizeof(k1));
    pqc_secure_clear(pad, sizeof(pad));
    pqc_secure_clear(digest, sizeof(digest));
    return ok ? 0 : -1;
}

void pqc_ngcc_hash512_clear(pqc_ngcc_hash512 *state) {
    if (state) pqc_secure_clear(state, sizeof(*state));
}
