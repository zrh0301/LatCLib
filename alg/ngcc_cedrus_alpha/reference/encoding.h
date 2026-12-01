#ifndef PQC_CEDRUS_ALPHA_ENCODING_H
#define PQC_CEDRUS_ALPHA_ENCODING_H
#include "util/u256.h"
/* Immutable fixed160f count table; invalid rows/sums produce zero. */
void ccalpha_count(pqc_u256 *out,unsigned row,unsigned sum);
/* Full BE160-bit message; unchanged output on internal invariant failure. */
int ccalpha_encode(unsigned out[40],const uint8_t message[20]);
#endif
