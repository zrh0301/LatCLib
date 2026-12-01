#ifndef PQC_NGCC_XOF_H
#define PQC_NGCC_XOF_H
#include "sym/sm3.h"
#include <stddef.h>
#include <stdint.h>
#define PQC_NGCC_XOF_MAX_INPUT_BYTES (UINT32_MAX - UINT32_C(4))
#ifdef __cplusplus
extern "C" {
#endif
/* Byte-oriented streaming view of pseudoXOF: SM3(message || BE32(counter)),
 * counter starting at 1. Exact byte compatibility, no allocation or replay.
 * State is caller-owned and contains sensitive material. init/bytes return
 * zero on success, -1 otherwise. Invalid calls leave state/output unchanged;
 * an operational SM3 error clears the requested output and preserves state.
 * Input length must not exceed PQC_NGCC_XOF_MAX_INPUT_BYTES. This bounds the
 * single SM3 absorption plus its four-byte counter. Input, output and state
 * must be disjoint. bytes requires a successfully initialized state that the
 * caller has not modified. Clear when done; reinitialize before further use
 * after clear. */
typedef struct {
    sm3_ctx prefix;
    uint8_t block[32];
    uint64_t consumed;
    uint32_t next_counter;
    unsigned used;
} pqc_ngcc_xof;
int pqc_ngcc_xof_init(pqc_ngcc_xof *,const uint8_t *,size_t);
int pqc_ngcc_xof_bytes(pqc_ngcc_xof *,uint8_t *,size_t);
void pqc_ngcc_xof_clear(pqc_ngcc_xof *);
/* Return pseudoXOF(message)[offset:offset+len]. For valid arguments and
 * successful primitive calls with nonzero len, precisely ceil(len/32)+1
 * blocks are hashed, with no offset-indexed memory access or offset-dependent
 * branches after argument validation. Both lengths are public; offset may be
 * secret. Input length must not exceed PQC_NGCC_XOF_MAX_INPUT_BYTES.
 * Rejected arguments leave output unchanged; operational errors clear output.
 * No allocation. Zero len permits NULL output. Not an independent XOF design. */
int pqc_ngcc_xof_range(uint8_t *,size_t,const uint8_t *,size_t,uint64_t);
#ifdef __cplusplus
}
#endif
#endif
