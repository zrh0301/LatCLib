#ifndef PQC_DTRULIGHT_REDUCE_H
#define PQC_DTRULIGHT_REDUCE_H
#include "../namespace.h"
#include "params.h"
#include "poly/fp16.h"
/* R=2^16: R mod769=171, R^2 mod769=19, q^-1 modR=64769.
 * The NTT uses a different Barrett representative than generic fp16_barrett. */
extern const fp16_ctx pqc_dtrulight_field;
int16_t montgomery_reduce(int32_t a);
int16_t barrett_reduce(int16_t a);
int16_t fqcsubq(int16_t a);
int16_t fqmul(int16_t a, int16_t b);
int16_t fqinv(int16_t a);
#endif
