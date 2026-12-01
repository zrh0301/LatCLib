/* Galas-160F transcript mapping over shared, value-copyable SM3 streams.
 * Hashes append LE32 counters from0 to the transcript before pseudohash512.
 * PRG frames are seed20||iv20||tweak4||counter4 (leaf counter is one byte).
 * The public backend-selection domain is not itself absorbed. */
#include "xof.h"
#include "util/secure_clear.h"
#include <string.h>

void xof_init(galas_operation *op,xof_ctx *ctx,unsigned lambda_bits,xof_domain_t domain) {
    memset(ctx,0,sizeof(*ctx));ctx->op=op;ctx->domain=(uint8_t)domain;ctx->block_used=64;
    if(lambda_bits!=160){op->failed=1;return;}
    if(!op->failed && XOF_IS_HASH_DOMAIN(ctx->domain) && pqc_ngcc_hash512_init(&ctx->hash))op->failed=1;
}
void xof_update(xof_ctx *ctx,const void *data,size_t len) {
    if(ctx->op->failed)return;
    if(ctx->finalized||(!data&&len)){ctx->op->failed=1;return;}
    if(XOF_IS_HASH_DOMAIN(ctx->domain)) {
        if(pqc_ngcc_hash512_update(&ctx->hash,data,len))ctx->op->failed=1;
    } else {
        if(len>sizeof(ctx->seed_frame)-ctx->frame_bytes){ctx->op->failed=1;return;}
        if(len)memcpy(ctx->seed_frame+ctx->frame_bytes,data,len);
        ctx->frame_bytes+=len;
    }
}
void xof_update_u16(xof_ctx *ctx,uint16_t v) {
    const uint8_t bytes[2]={(uint8_t)v,(uint8_t)(v>>8)};xof_update(ctx,bytes,2);
}
void xof_update_u32(xof_ctx *ctx,uint32_t v) {
    const uint8_t bytes[4]={(uint8_t)v,(uint8_t)(v>>8),(uint8_t)(v>>16),(uint8_t)(v>>24)};xof_update(ctx,bytes,4);
}
void xof_final(xof_ctx *ctx) {
    if(ctx->finalized||ctx->op->failed)return;
    if(!XOF_IS_HASH_DOMAIN(ctx->domain)&&pqc_ngcc_xof_init(&ctx->prg,ctx->seed_frame,ctx->frame_bytes))ctx->op->failed=1;
    ctx->finalized=1;
}
void xof_squeeze(xof_ctx *ctx,void *dst,size_t len) {
    uint8_t *out=dst;
    if((!out&&len)||len>UINT64_C(0x100000000)*64-ctx->output_bytes){ctx->op->failed=1;return;}
    if(!ctx->finalized)xof_final(ctx);
    if(!ctx->op->failed && !XOF_IS_HASH_DOMAIN(ctx->domain)) {
        if(pqc_ngcc_xof_bytes(&ctx->prg,out,len))ctx->op->failed=1;
    } else if(!ctx->op->failed) {
        size_t offset=0;
        while(offset<len && !ctx->op->failed) {
            if(ctx->block_used==64) {
                const uint32_t counter=(uint32_t)ctx->next_counter;
                const uint8_t bytes[4]={(uint8_t)counter,(uint8_t)(counter>>8),(uint8_t)(counter>>16),(uint8_t)(counter>>24)};
                pqc_ngcc_hash512 local=ctx->hash;
                if(ctx->next_counter>UINT32_MAX||pqc_ngcc_hash512_update(&local,bytes,4)||pqc_ngcc_hash512_final(&local,ctx->block))ctx->op->failed=1;
                pqc_ngcc_hash512_clear(&local);
                ++ctx->next_counter;ctx->block_used=0;
            }
            if(ctx->op->failed)break;
            size_t take=64-ctx->block_used;if(take>len-offset)take=len-offset;
            memcpy(out+offset,ctx->block+ctx->block_used,take);ctx->block_used+=(unsigned)take;offset+=take;
        }
    }
    if(ctx->op->failed){if(out)pqc_secure_clear(out,len);}else ctx->output_bytes+=len;
}
void xof_clear(xof_ctx *ctx) {pqc_secure_clear(ctx,sizeof(*ctx));}
void xof_oneshot(galas_operation *op,unsigned lambda_bits,xof_domain_t domain,
                 const void *data,size_t len,void *out,size_t out_len) {
    xof_ctx ctx;xof_init(op,&ctx,lambda_bits,domain);xof_update(&ctx,data,len);xof_final(&ctx);xof_squeeze(&ctx,out,out_len);xof_clear(&ctx);
}
