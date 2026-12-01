#include "reduce.h"
#include "poly/ring769.h"
const fp16_ctx pqc_dtrulight_field = {769,64769,42,19};
int16_t montgomery_reduce(int32_t a) { return pqc_q769_montgomery_reduce(a); }
int16_t barrett_reduce(int16_t a) { return pqc_q769_barrett_reduce(a); }
int16_t fqcsubq(int16_t a) { return pqc_q769_canonical(a); }
int16_t fqmul(int16_t a,int16_t b) { return pqc_q769_fqmul(a,b); }
int16_t fqinv(int16_t a) { return pqc_q769_inverse(a); }
