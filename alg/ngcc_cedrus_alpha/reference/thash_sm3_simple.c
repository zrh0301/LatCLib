#include "thash.h"
#include "hash.h"
#include <string.h>
void thash(unsigned char *out,const unsigned char *in,unsigned blocks,
           const unsigned char *pub_seed,uint32_t addr[8],ca_operation *op)
{
    ca_hash h;uint8_t temp[32];ca_hash_init(&h,op);
    ca_hash_update(&h,pub_seed,SPX_N);ca_hash_update(&h,addr,SPX_ADDR_BYTES);
    ca_hash_update(&h,in,(size_t)blocks*SPX_N);ca_hash_final(&h,temp);
    memcpy(out,temp,SPX_N);pqc_secure_clear(temp,sizeof(temp));
}
