#include "thash.h"
#include "hash.h"
#include <string.h>
void thash(unsigned char *out,const unsigned char *in,unsigned blocks,
           const spx_ctx *ctx,uint32_t addr[8])
{
    cc_hash h;uint8_t temp[32];cc_hash_init(&h,ctx->op);
    cc_hash_update(&h,ctx->pub_seed,SPX_N);cc_hash_update(&h,addr,SPX_ADDR_BYTES);
    cc_hash_update(&h,in,(size_t)blocks*SPX_N);cc_hash_final(&h,temp);
    memcpy(out,temp,SPX_N);pqc_secure_clear(temp,sizeof(temp));
}
void thash_init_bitmask(unsigned char *out,unsigned blocks,const spx_ctx *ctx,uint32_t addr[8])
{(void)out;(void)blocks;(void)ctx;(void)addr;}
void thash_fin(unsigned char *out,const unsigned char *in,unsigned blocks,
               const spx_ctx *ctx,uint32_t addr[8],const unsigned char *mask)
{(void)mask;thash(out,in,blocks,ctx,addr);}
