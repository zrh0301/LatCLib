/*
 * gf2n.c — portable GF(2^n) arithmetic. See gf2n.h.
 *
 * The selected 160F field and 64-bit auxiliary field use shared fixed-domain
 * arithmetic. Serialization and protocol-facing limb adapters remain here.
 */
#include "gf2n.h"
#include <string.h>

#include "gf/gf2ext.h"

int gf_init(gf_ctx* ctx, unsigned n) {
    if (!ctx || (n != 64 && n != 160)) return -1;
    memset(ctx, 0, sizeof(*ctx));
    ctx->n = ctx->nbits = n;
    ctx->nbytes = n / 8;
    ctx->nlimbs = GF_LIMBS(n);
    ctx->phi[0] = n == 64 ? UINT64_C(0x1b) : UINT64_C(0x2d);
    ctx->phi[n / 64] |= UINT64_C(1) << (n % 64);
    return 0;
}

void gf_zero(const gf_ctx* ctx, gf_limb_t* out) {
    for (unsigned i = 0; i < ctx->nlimbs; ++i) out[i] = 0;
}
void gf_copy(const gf_ctx* ctx, gf_limb_t* out, const gf_limb_t* a) {
    for (unsigned i = 0; i < ctx->nlimbs; ++i) out[i] = a[i];
}
int gf_is_zero(const gf_ctx* ctx, const gf_limb_t* a) {
    for (unsigned i = 0; i < ctx->nlimbs; ++i) if (a[i]) return 0;
    return 1;
}
void gf_from_bytes(const gf_ctx* ctx, gf_limb_t* out, const uint8_t* in) {
    gf_zero(ctx, out);
    for (unsigned i = 0; i < ctx->nbytes; ++i)
        out[i / 8] |= ((gf_limb_t)in[i]) << (8 * (i % 8));
}
void gf_to_bytes(const gf_ctx* ctx, uint8_t* out, const gf_limb_t* a) {
    for (unsigned i = 0; i < ctx->nbytes; ++i)
        out[i] = (uint8_t)(a[i / 8] >> (8 * (i % 8)));
}
void gf_add(const gf_ctx* ctx, gf_limb_t* out, const gf_limb_t* a, const gf_limb_t* b) {
    for (unsigned i = 0; i < ctx->nlimbs; ++i) out[i] = a[i] ^ b[i];
}
void gf_xor(const gf_ctx* ctx, gf_limb_t* a, const gf_limb_t* b) {
    for (unsigned i = 0; i < ctx->nlimbs; ++i) a[i] ^= b[i];
}

/* The module exposes only 160F; 64 is the small universal-hash field.
 * Array-to-value copies avoid struct/limb strict-aliasing assumptions. */
void gf_mul(const gf_ctx* ctx, gf_limb_t* out, const gf_limb_t* a, const gf_limb_t* b) {
    if (ctx->n == 64) { out[0] = pqc_gf2ext64_mul(a[0], b[0]); return; }
    pqc_gf2ext160 x, y, z;
    memcpy(x.values, a, sizeof(x.values));
    memcpy(y.values, b, sizeof(y.values));
    pqc_gf2ext160_mul(&z, &x, &y);
    memcpy(out, z.values, sizeof(z.values));
}
void gf_sqr(const gf_ctx* ctx, gf_limb_t* out, const gf_limb_t* a) {
    if (ctx->n == 64) { out[0] = pqc_gf2ext64_mul(a[0], a[0]); return; }
    pqc_gf2ext160 x, z;
    memcpy(x.values, a, sizeof(x.values));
    pqc_gf2ext160_sqr(&z, &x);
    memcpy(out, z.values, sizeof(z.values));
}
void gf_frobenius(const gf_ctx* ctx, gf_limb_t* out, const gf_limb_t* a, unsigned j) {
    gf_copy(ctx, out, a);
    for (unsigned k = 0; k < j; ++k) gf_sqr(ctx, out, out);
}
void gf_inv(const gf_ctx* ctx, gf_limb_t* out, const gf_limb_t* a) {
    (void)ctx; /* Inversion is used only by the 160-bit OWF relation. */
    pqc_gf2ext160 x, z;
    memcpy(x.values, a, sizeof(x.values));
    pqc_gf2ext160_inv(&z, &x);
    memcpy(out, z.values, sizeof(z.values));
}
