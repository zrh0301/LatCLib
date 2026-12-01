#ifndef PQC_CEDRUS_C_OPERATION_H
#define PQC_CEDRUS_C_OPERATION_H
#include "ngcc/rng.h"
#include "util/secure_clear.h"
typedef struct {pqc_ngcc_rng rng;int failed;} cc_operation;
#endif
