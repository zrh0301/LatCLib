/* NTRE-128 reference, NGCC kem-27; ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043. Adapted for shared LatCLib kernels. */
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "ntt.h"
#include "poly/poly16.h"
#include "util/secure_clear.h"

static int16_t center_mod_q(int32_t a)
{
    a %= NTRE_Q;
    a += (a >> 31) & NTRE_Q;
    a -= NTRE_Q & -(int32_t)(a > NTRE_Q / 2);
    return (int16_t)a;
}

static uint16_t freeze_u12(int32_t a)
{
    a %= NTRE_Q;
    a += (a >> 31) & NTRE_Q;
    return (uint16_t)a;
}

void poly_tobytes(uint8_t r[NTRE_POLYBYTES], const poly *a)
{
    int16_t canonical[NTRE_N];
    for (size_t i = 0; i < NTRE_N; ++i)
        canonical[i] = (int16_t)freeze_u12(a->coeffs[i]);
    fp16_poly_encode(r, canonical, NTRE_N, 12);
    pqc_secure_clear(canonical, sizeof(canonical));
}

void poly_frombytes(poly *r, const uint8_t a[NTRE_POLYBYTES])
{
    fp16_poly_decode(r->coeffs, a, NTRE_N, 12);
}

/* NTRE uses separate sign bit planes; contiguous shared CBD has a different
 * byte schedule and cannot replace this sampler. */
void poly_cbd1(poly *r, const uint8_t buf[NTRE_SAMPLEBYTES])
{
    for (size_t i = 0; i < NTRE_N / 8; i++) {
        uint8_t lo = buf[i];
        uint8_t hi = buf[i + NTRE_N / 8];

        for (size_t j = 0; j < 8; j++) {
            r->coeffs[8 * i + j] = (int16_t)((int)(lo & 1U) - (int)(hi & 1U));
            lo >>= 1;
            hi >>= 1;
        }
    }
}

void poly_cbd1_prime(poly *r,
                     const uint8_t msg[NTRE_MSGBYTES],
                     const uint8_t coins[NTRE_ERROR_RANDOMBYTES])
{
    for (size_t i = 0; i < NTRE_N / 8; i++) {
        uint8_t m = msg[i];
        uint8_t c = coins[i];

        for (size_t j = 0; j < 8; j++) {
            uint8_t beta0 = m & 1U;
            uint8_t beta1 = c & 1U;
            /* kem-27-2: no control flow on a recovered message bit. */
            r->coeffs[8 * i + j] = (int16_t)((int)beta0 * (1 - 2 * (int)beta1));
            m >>= 1;
            c >>= 1;
        }
    }
}

void poly_msg_mod2_to_bytes(uint8_t msg[NTRE_MSGBYTES], const poly *a)
{
    memset(msg, 0, NTRE_MSGBYTES);

    for (size_t i = 0; i < NTRE_N; i++) {
        int16_t c = center_mod_q(a->coeffs[i]);
        msg[i >> 3] |= (uint8_t)((c & 1) << (i & 7));
    }
}

void poly_ntt(poly *r)    { ntt(r->coeffs); }
void poly_invntt(poly *r) { invntt(r->coeffs); }

int poly_baseinv(poly *r, const poly *a)
{
#if NTRE_D == 3
    for (size_t i = 0; i < NTRE_N / 6; i++) {
        if (baseinv(r->coeffs + 6 * i, a->coeffs + 6 * i, base_zetas[i])) {
            memset(r, 0, sizeof(*r));
            return 1;
        }
        if (baseinv(r->coeffs + 6 * i + 3, a->coeffs + 6 * i + 3, -base_zetas[i])) {
            memset(r, 0, sizeof(*r));
            return 1;
        }
    }
#elif NTRE_D == 4
    for (size_t i = 0; i < NTRE_N / 8; i++) {
        if (baseinv(r->coeffs + 8 * i, a->coeffs + 8 * i, base_zetas[i])) {
            memset(r, 0, sizeof(*r));
            return 1;
        }
        if (baseinv(r->coeffs + 8 * i + 4, a->coeffs + 8 * i + 4, -base_zetas[i])) {
            memset(r, 0, sizeof(*r));
            return 1;
        }
    }
#else
#error "Unsupported NTRE_D"
#endif
    return 0;
}

void poly_basemul(poly *r, const poly *a, const poly *b)
{
#if NTRE_D == 3
    for (size_t i = 0; i < NTRE_N / 6; i++) {
        basemul(r->coeffs + 6 * i,
                a->coeffs + 6 * i,
                b->coeffs + 6 * i,
                base_zetas[i]);
        basemul(r->coeffs + 6 * i + 3,
                a->coeffs + 6 * i + 3,
                b->coeffs + 6 * i + 3,
                -base_zetas[i]);
    }
#elif NTRE_D == 4
    for (size_t i = 0; i < NTRE_N / 8; i++) {
        basemul(r->coeffs + 8 * i,
                a->coeffs + 8 * i,
                b->coeffs + 8 * i,
                base_zetas[i]);
        basemul(r->coeffs + 8 * i + 4,
                a->coeffs + 8 * i + 4,
                b->coeffs + 8 * i + 4,
                -base_zetas[i]);
    }
#endif
}

void poly_basemul_add(poly *r, const poly *a, const poly *b, const poly *c)
{
#if NTRE_D == 3
    for (size_t i = 0; i < NTRE_N / 6; i++) {
        basemul_add(r->coeffs + 6 * i,
                    a->coeffs + 6 * i,
                    b->coeffs + 6 * i,
                    c->coeffs + 6 * i,
                    base_zetas[i]);
        basemul_add(r->coeffs + 6 * i + 3,
                    a->coeffs + 6 * i + 3,
                    b->coeffs + 6 * i + 3,
                    c->coeffs + 6 * i + 3,
                    -base_zetas[i]);
    }
#elif NTRE_D == 4
    for (size_t i = 0; i < NTRE_N / 8; i++) {
        basemul_add(r->coeffs + 8 * i,
                    a->coeffs + 8 * i,
                    b->coeffs + 8 * i,
                    c->coeffs + 8 * i,
                    base_zetas[i]);
        basemul_add(r->coeffs + 8 * i + 4,
                    a->coeffs + 8 * i + 4,
                    b->coeffs + 8 * i + 4,
                    c->coeffs + 8 * i + 4,
                    -base_zetas[i]);
    }
#endif
}

void poly_sub(poly *r, const poly *a, const poly *b)
{
    fp16_poly_sub(r->coeffs, a->coeffs, b->coeffs, NTRE_N);
}

void poly_double(poly *r, const poly *a)
{
    fp16_poly_add(r->coeffs, a->coeffs, a->coeffs, NTRE_N);
}

void poly_double_add_one(poly *r, const poly *a)
{
    poly_double(r, a);
    r->coeffs[0] = (int16_t)(r->coeffs[0] + 1);
}
