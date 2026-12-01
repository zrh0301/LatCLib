/* TriQ RS(42,16) composition with shared tripled RM(1,7). */
#include "namespace.h"
#include "code.h"
#include "reed_solomon.h"
#include "code/reed_muller.h"
#include "util/secure_clear.h"
int code_encode(uint64_t *out,const uint64_t *message)
{
    uint64_t symbols[VEC_N1_SIZE_64]={0};
    reed_solomon_encode(symbols,message);
    int rc=pqc_reed_muller_encode(out,(const uint8_t *)symbols,PARAM_N1,3);
    pqc_secure_clear(symbols,sizeof(symbols));return rc;
}
int code_decode(uint64_t *message,const uint64_t *in)
{
    uint64_t symbols[VEC_N1_SIZE_64]={0};
    int rc=pqc_reed_muller_decode((uint8_t *)symbols,in,PARAM_N1,3);
    if(!rc)rc=reed_solomon_decode(message,symbols);
    pqc_secure_clear(symbols,sizeof(symbols));return rc;
}
