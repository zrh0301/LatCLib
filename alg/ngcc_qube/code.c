#include "internal.h"
#include "code/reed_muller.h"
#include "util/secure_clear.h"
int pqc_qube_code_encode(uint64_t out[204],const uint8_t message[16])
{
    uint8_t symbols[34];pqc_qube_rs_encode(symbols,message);
    int rc=pqc_reed_muller_encode(out,symbols,34,3);pqc_secure_clear(symbols,sizeof symbols);return rc;
}
int pqc_qube_code_decode(uint8_t message[16],const uint64_t in[204])
{
    uint8_t symbols[34];int rc=pqc_reed_muller_decode(symbols,in,34,3);
    if(!rc)rc=pqc_qube_rs_decode(message,symbols);
    pqc_secure_clear(symbols,sizeof symbols);return rc;
}
