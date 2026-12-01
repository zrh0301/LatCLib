/* The ICCS transcript mapping retained byte for byte, using shared streaming
 * SM3. All contexts are value-copyable; no transcript-sized allocation exists.
 * The 512-bit mapping is the ICCS placeholder, not a new security claim. */
#include "random_oracle.h"
#include <string.h>
#include "util/secure_clear.h"

static void hash_init(chinith_operation *op, sm3_ctx *ctx) {
    if (!op->failed && sm3_init(ctx) != 1) op->failed = 1;
}
static void hash_update(chinith_operation *op, sm3_ctx *ctx, const void *in, size_t n) {
    if (!op->failed && sm3_update(ctx, in, n) != 1) op->failed = 1;
}
static void hash_final(chinith_operation *op, uint8_t out[32], sm3_ctx *ctx) {
    if (!op->failed && sm3_final(out, ctx) != 1) op->failed = 1;
}

void new_hash_init(new_hash_context_t *ctx, chinith_operation *op, int wide) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->op = op;
    ctx->wide = !!wide;
    if (wide) {
        if (!op->failed && pqc_ngcc_hash512_init(&ctx->state.hash512)) op->failed = 1;
    } else hash_init(op, &ctx->state.prefix);
}
void new_hash_reset(new_hash_context_t *ctx) {
    chinith_operation *op = ctx->op;
    const int wide = ctx->wide;
    new_hash_init(ctx, op, wide);
}
void new_hash_update(new_hash_context_t *ctx, const uint8_t *input, size_t n) {
    /* Reserve room for HMAC's block, the domain byte, and final counters. */
    if (ctx->finalized || (!input && n) ||
        (uint64_t)n > UINT64_MAX / 8u - 128u - ctx->input_bytes) {
        ctx->op->failed = 1;
        return;
    }
    ctx->input_bytes += n;
    if (ctx->wide) {
        if (!ctx->op->failed && pqc_ngcc_hash512_update(&ctx->state.hash512, input, n)) ctx->op->failed = 1;
    } else hash_update(ctx->op, &ctx->state.prefix, input, n);
}
void new_hash_final(new_hash_context_t *ctx, uint8_t domain, size_t outlen) {
    chinith_operation *op = ctx->op;
    sm3_ctx plain;
    memset(&plain, 0, sizeof(plain));
    if (ctx->finalized || !outlen || outlen > sizeof(ctx->output) ||
        (ctx->wide && outlen != 64) || (!ctx->wide && outlen == 64)) {
        op->failed = 1;
        return;
    }
    ctx->output_bytes_len = outlen;
    ctx->output_off = 0;
    ctx->finalized = 1;
    if (ctx->wide) {
        pqc_ngcc_hash512 hash = ctx->state.hash512;
        if (!op->failed && (pqc_ngcc_hash512_update(&hash, &domain, 1) ||
                           pqc_ngcc_hash512_final(&hash, ctx->output))) op->failed = 1;
        pqc_ngcc_hash512_clear(&hash);
    } else {
        plain = ctx->state.prefix;
        hash_update(op, &plain, &domain, 1);
        if (outlen == 32) {
            hash_final(op, ctx->output, &plain);
        } else {
            size_t off = 0;
            for (uint32_t counter = 1; off < outlen; ++counter) {
                uint8_t digest[32] = {0};
                const uint8_t bytes[4] = {(uint8_t)(counter >> 24), (uint8_t)(counter >> 16),
                                          (uint8_t)(counter >> 8), (uint8_t)counter};
                sm3_ctx block = plain;
                hash_update(op, &block, bytes, sizeof(bytes));
                hash_final(op, digest, &block);
                const size_t n = outlen - off < sizeof(digest) ? outlen - off : sizeof(digest);
                memcpy(ctx->output + off, digest, n);
                off += n;
                pqc_secure_clear(&block, sizeof(block));
                pqc_secure_clear(digest, sizeof(digest));
            }
        }
    }
    pqc_secure_clear(&plain, sizeof(plain));
    if (op->failed) memset(ctx->output, 0, sizeof(ctx->output));
}
void new_hash_squeeze(new_hash_context_t *ctx, uint8_t *dst, size_t n) {
    if ((!dst && n) || !ctx->finalized || ctx->output_off > ctx->output_bytes_len ||
        n > ctx->output_bytes_len - ctx->output_off) {
        ctx->op->failed = 1;
        return;
    }
    if (n) memcpy(dst, ctx->output + ctx->output_off, n);
    ctx->output_off += n;
}
void new_hash_clear(new_hash_context_t *ctx) {
    pqc_secure_clear(ctx, sizeof(*ctx));
}
void H1_init(H1_context_t *ctx, chinith_operation *op) { new_hash_init(ctx, op, 1); }
void H1_reset(H1_context_t *ctx) { new_hash_reset(ctx); }
void H1_update(H1_context_t *ctx, const uint8_t *src, size_t n) { new_hash_update(ctx, src, n); }
void H1_final_keep(const params_t *params, H1_context_t *ctx, uint8_t *digest) {
    const size_t n = (size_t)params->n_leaf * params->prg_block_bytes;
    new_hash_final(ctx, 1, n); new_hash_squeeze(ctx, digest, n);
}
void H1_clear(H1_context_t *ctx) { new_hash_clear(ctx); }
void H1_final(const params_t *params, H1_context_t *ctx, uint8_t *digest) {
    H1_final_keep(params, ctx, digest); H1_clear(ctx);
}
void H2_init(H2_context_t *ctx, chinith_operation *op) { new_hash_init(ctx, op, 0); }
void H2_update(H2_context_t *ctx, const uint8_t *src, size_t n) { new_hash_update(ctx, src, n); }
static void h2_final(H2_context_t *ctx, uint8_t domain, uint8_t *out, size_t n) {
    new_hash_final(ctx, domain, n); new_hash_squeeze(ctx, out, n); new_hash_clear(ctx);
}
void H2_0_final(const params_t *p, H2_context_t *ctx, uint8_t *out) { h2_final(ctx, 8, out, 2u*p->lambda_bytes); }
void H2_1_final(const params_t *p, H2_context_t *ctx, uint8_t *out) { h2_final(ctx, 9, out, 5u*p->lambda_f_bytes+8u); }
void H2_2_final(const params_t *p, H2_context_t *ctx, uint8_t *out) { h2_final(ctx, 10, out, 3u*p->lambda_f_bytes+8u); }
void H2_3_final(const params_t *p, H2_context_t *ctx, uint8_t *out) { h2_final(ctx, 11, out, p->lambda_f_bytes); }
void H2_3_final_u32_le(const params_t *p, const H2_context_t *ctx, uint32_t ctr, uint8_t *out) {
    const uint8_t bytes[4] = {(uint8_t)ctr, (uint8_t)(ctr >> 8), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 24)};
    H2_context_t copy = *ctx;
    H2_update(&copy, bytes, sizeof(bytes)); H2_3_final(p, &copy, out);
}
void H2_3_final_u32_le_batch4(const params_t *p, const H2_context_t *ctx,
                             uint32_t ctr, uint8_t *const out[4], size_t lanes) {
    if (lanes > 4 || (lanes && lanes - 1u > UINT32_MAX - ctr)) { ctx->op->failed = 1; return; }
    for (size_t i = 0; i < lanes; ++i) H2_3_final_u32_le(p, ctx, ctr + (uint32_t)i, out[i]);
}
void H3_init(H3_context_t *ctx, chinith_operation *op) { new_hash_init(ctx, op, 1); }
void H3_update(H3_context_t *ctx, const uint8_t *src, size_t n) { new_hash_update(ctx, src, n); }
void H3_final(const params_t *p, H3_context_t *ctx, uint8_t *out, uint8_t *iv) {
    new_hash_final(ctx, 3, p->lambda_prg_bytes+p->lambda_iv_bytes);
    new_hash_squeeze(ctx, out, p->lambda_prg_bytes);
    new_hash_squeeze(ctx, iv, p->lambda_iv_bytes);
    new_hash_clear(ctx);
}
void H4_init(H4_context_t *ctx, chinith_operation *op) { new_hash_init(ctx, op, 0); }
void H4_update(const params_t *p, H4_context_t *ctx, const uint8_t *src) { new_hash_update(ctx, src, p->lambda_iv_bytes); }
void H4_final(const params_t *p, H4_context_t *ctx, uint8_t *iv) {
    new_hash_final(ctx, 4, p->iv_bytes); new_hash_squeeze(ctx, iv, p->iv_bytes); new_hash_clear(ctx);
}
