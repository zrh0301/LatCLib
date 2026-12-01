#ifndef SPX_CONTEXT_H
#define SPX_CONTEXT_H

#include <stdint.h>
#include "params.h"
#include "operation.h"

typedef struct {
    cc_operation *op;
    uint8_t pub_seed[SPX_N];
    uint8_t sk_seed[SPX_N];
} spx_ctx;

#endif
