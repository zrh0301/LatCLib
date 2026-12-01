#ifndef PQC_COMPASS_SIG_SYMMETRIC_H
#define PQC_COMPASS_SIG_SYMMETRIC_H
#include "params.h"
#include "operation.h"
#include <stddef.h>
#include <stdint.h>
/* Submitted SM3 counter construction, despite its original SHAKE names.
 * Fixed storage; no shared mutable state or borrowed buffer pointers. */
typedef struct {
    uint8_t absorb_buf[512], squeeze_buf[32];
    size_t absorb_len, squeeze_pos;
    uint32_t counter, stream_blocks;
    unsigned finalized, exhausted;
    cs_operation *op;
} keccak_state;
typedef keccak_state stream128_state;
typedef keccak_state stream256_state;
#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define STREAM128_BLOCKBYTES SHAKE128_RATE
#define STREAM256_BLOCKBYTES SHAKE256_RATE
void state_cleanup(keccak_state *s);
void shake128_init(keccak_state *s, cs_operation *op);
void shake128_absorb(keccak_state *s, const uint8_t *p, size_t n);
void shake128_finalize(keccak_state *s);
void shake128_squeeze(uint8_t *out, size_t n, keccak_state *s);
void shake128_squeezeblocks(uint8_t *out, size_t blocks, keccak_state *s);
void shake128_absorb_once(keccak_state *s,const uint8_t *p,size_t n,cs_operation *op);
void shake256_init(keccak_state *s, cs_operation *op);
void shake256_absorb(keccak_state *s, const uint8_t *p, size_t n);
void shake256_finalize(keccak_state *s);
void shake256_squeeze(uint8_t *out, size_t n, keccak_state *s);
void shake256_squeezeblocks(uint8_t *out, size_t blocks, keccak_state *s);
void shake256_absorb_once(keccak_state *s,const uint8_t *p,size_t n,cs_operation *op);
void shake128(uint8_t *out,size_t n,const uint8_t *p,size_t len,cs_operation *op);
void shake256(uint8_t *out,size_t n,const uint8_t *p,size_t len,cs_operation *op);
void COMPASS_SIG_shake128_stream_init(keccak_state *s,const uint8_t seed[SEEDBYTES],uint16_t nonce,cs_operation *op);
void COMPASS_SIG_shake256_stream_init(keccak_state *s,const uint8_t seed[CRHBYTES],uint16_t nonce,cs_operation *op);
#define stream128_init COMPASS_SIG_shake128_stream_init
#define stream256_init COMPASS_SIG_shake256_stream_init
#define stream128_squeezeblocks shake128_squeezeblocks
#define stream256_squeezeblocks shake256_squeezeblocks
#endif
