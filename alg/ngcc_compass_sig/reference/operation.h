#ifndef PQC_COMPASS_SIG_OPERATION_H
#define PQC_COMPASS_SIG_OPERATION_H
#include "ngcc/rng.h"
#include "util/secure_clear.h"
typedef struct { pqc_ngcc_rng rng; int failed; } cs_operation;
#endif
