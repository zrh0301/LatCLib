#ifndef PQC_QL_UTILS_H
#define PQC_QL_UTILS_H
#include "operation.h"
#include "util/secure_clear.h"
#include "util/ct.h"
#define secure_zero pqc_secure_clear
#define ct_memcmp(a,b,n) (!pqc_ct_equal((a),(b),(n)))
int randombytes(uint8_t *out,size_t len,ql_operation *op);
#endif
