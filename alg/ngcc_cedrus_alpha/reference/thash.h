#include "operation.h"
#ifndef SPX_THASH_H
#define SPX_THASH_H

#include <stdint.h>

void thash(unsigned char *out, const unsigned char *in, unsigned int inblocks,
           const unsigned char *pub_seed, uint32_t addr[8], ca_operation *op);

#endif
