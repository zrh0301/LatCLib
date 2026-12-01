#include "utils.h"
int randombytes(uint8_t *out,size_t len,ql_operation *op)
{
    if(op->failed || pqc_ngcc_rng_bytes(&op->rng,out,len)!=0) {op->failed=1;return -1;}
    return 0;
}
