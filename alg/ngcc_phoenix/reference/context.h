#ifndef PQC_NGCC_PHOENIX_CONTEXT_H
#define PQC_NGCC_PHOENIX_CONTEXT_H
#include <stdint.h>
#include "params.h"
#include "sym/keccak.h"
typedef struct {
    uint8_t pub_seed[SPX_N];
    uint8_t sk_seed[SPX_N];
    KECCAK1600_CTX state_seeded_shake[1];
} spx_ctx;
#endif
