/* FLIT128 F2 decoder; source and notice: see poly.c. Fixed-work packing
 * and masked multiplication remove coefficient-dependent branches.
 * This is not a whole-implementation side-channel certification. */
#include "decode.h"
#include "params.h"
#include <stdint.h>
#include <string.h>
#include "util/secure_clear.h"
#include "poly/gf2x.h"

#define F1_N (N / 2)

#define F1_NWORDS ((F1_N + 63) / 64)

typedef struct {
    uint64_t w[F1_NWORDS];
} poly_f1_u64;

static inline int f1u64_getbit(const poly_f1_u64 *p, int i)
{
    return (int)((p->w[i >> 6] >> (i & 63)) & 1);
}

static int f1u64_eval_one(const poly_f1_u64 *a)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < F1_NWORDS; i++)
        v ^= a->w[i];
    v ^= v >> 32; v ^= v >> 16; v ^= v >> 8;
    v ^= v >> 4;  v ^= v >> 2;  v ^= v >> 1;
    return (int)(v & 1);
}

static void f1u64_translate(poly_f1_u64 *f)
{
    int s, w, ws, i, j;
    for (s = 1; s < F1_N; s <<= 1) {
        if (s < 64) {
            uint64_t mask = ~0ULL / ((1ULL << s) + 1);
            for (w = 0; w < F1_NWORDS; w++)
                f->w[w] ^= (f->w[w] >> s) & mask;
        } else {
            ws = s >> 6;
            for (i = 0; i < F1_NWORDS; i += 2 * ws)
                for (j = 0; j < ws; j++)
                    f->w[i + j] ^= f->w[i + ws + j];
        }
    }
}

static uint64_t spread32(uint32_t x)
{
    uint64_t v = x;
    v = (v | (v << 16)) & 0x0000FFFF0000FFFFULL;
    v = (v | (v <<  8)) & 0x00FF00FF00FF00FFULL;
    v = (v | (v <<  4)) & 0x0F0F0F0F0F0F0F0FULL;
    v = (v | (v <<  2)) & 0x3333333333333333ULL;
    v = (v | (v <<  1)) & 0x5555555555555555ULL;
    return v;
}

static void f1u64_square_trunc(poly_f1_u64 *r, const poly_f1_u64 *a,
                                int prec, int trunc)
{
    int k, nchunks, lim, rem;
    uint32_t bits;

    memset(r, 0, sizeof(*r));
    lim = prec < trunc / 2 ? prec : trunc / 2;
    nchunks = (lim + 31) / 32;

    for (k = 0; k < nchunks; k++) {
        bits = (k & 1)
            ? (uint32_t)(a->w[k >> 1] >> 32)
            : (uint32_t)(a->w[k >> 1]);
        rem = lim - k * 32;
        if (rem < 32)
            bits &= (1U << rem) - 1;
        r->w[k] = spread32(bits);
    }
}

static void f1u64_mul_trunc(poly_f1_u64 *r, const poly_f1_u64 *a,
                             const poly_f1_u64 *b, int trunc)
{
    poly_f1_u64 tmp;
    int tw, i, w, ws, bs, lim;

    memset(&tmp, 0, sizeof(tmp));
    tw = (trunc + 63) >> 6;

    for (i = 0; i < trunc; i++) {
        uint64_t mask = -(uint64_t)f1u64_getbit(b, i);
        ws = i >> 6;
        bs = i & 63;
        lim = tw - ws;
        if (lim > F1_NWORDS) lim = F1_NWORDS;

        if (bs == 0) {
            for (w = 0; w < lim; w++)
                tmp.w[w + ws] ^= a->w[w] & mask;
        } else {
            for (w = 0; w < lim; w++) {
                tmp.w[w + ws] ^= (a->w[w] << bs) & mask;
                if (w + ws + 1 < tw)
                    tmp.w[w + ws + 1] ^= (a->w[w] >> (64 - bs)) & mask;
            }
        }
    }
    if (trunc & 63)
        tmp.w[tw - 1] &= (1ULL << (trunc & 63)) - 1;
    *r = tmp;
    pqc_secure_clear(&tmp, sizeof(tmp));
}

static void f1u64_newton_inv(poly_f1_u64 *g, const poly_f1_u64 *fhat)
{
    poly_f1_u64 gsq;
    int prec, np;

    memset(g, 0, sizeof(*g));
    g->w[0] = 1;

    prec = 1;
    while (prec < F1_N) {
        np = prec << 1;
        if (np > F1_N) np = F1_N;

        f1u64_square_trunc(&gsq, g, prec, np);
        f1u64_mul_trunc(g, fhat, &gsq, np);

        prec = np;
    }
    pqc_secure_clear(&gsq, sizeof(gsq));
}

static void f1_pack(poly_f1_u64 *dst, const poly_f1 *src)
{
    unsigned int i;
    memset(dst, 0, sizeof(*dst));
    for (i = 0; i < F1_N; i++) {
        dst->w[i >> 6] |= (uint64_t)(src->coeffs[i] & 1) << (i & 63);
    }
}

static void f1_unpack(poly_f1 *dst, const poly_f1_u64 *src)
{
    unsigned int i;
    for (i = 0; i < F1_N; i++)
        dst->coeffs[i] = (int16_t)((src->w[i >> 6] >> (i & 63)) & 1);
}

/*************************************************
* Name:        poly_inv_in_F2
*
* Description: Fold f modulo x^256+1 and invert the result over F2.
*              Return 1 with the inverse on success, or 0 with the binary
*              projection in f1 when the polynomial is not invertible.
* 
* Arguments:   - poly *r: pointer to output polynomial (inverse of f)
*              - const poly *f: pointer to input polynomial
**************************************************/
int poly_inv_in_F2(poly_f1 *f1, const poly *f)
{
    unsigned int i;
    poly_f1_u64 bp, g;

    for (i = 0; i < N / 2; i++)
        f1->coeffs[i] = (f->coeffs[i] + f->coeffs[i + N/2]) & 1;

    f1_pack(&bp, f1);

    if (!f1u64_eval_one(&bp)) {
        pqc_secure_clear(&bp, sizeof(bp));
        return 0;
    }

    f1u64_translate(&bp);
    f1u64_newton_inv(&g, &bp);
    f1u64_translate(&g);
    f1_unpack(f1, &g);
    pqc_secure_clear(&bp, sizeof(bp));
    pqc_secure_clear(&g, sizeof(g));

    return 1;
}

static int f1u64_mul_ring(poly_f1_u64 *r,
                          const poly_f1_u64 *a,
                          const poly_f1_u64 *b)
{
    /* 4 input words: 4 + 4 copied inputs + 8 product words. */
    uint64_t workspace[16];
    int rc = pqc_gf2x_mul_cyclic(r->w, a->w, b->w, F1_N, workspace, 16);
    pqc_secure_clear(workspace, sizeof(workspace));
    return rc;
}

/*************************************************
* Name:        poly_decode_to_msg
*
* Description: Decode ciphertext polynomial c to message, using secret polynomial f1.
*           Message is 0/1 depending on whether corresponding coefficient of c·f1 is closer to 0 or to q/2.
*
* Arguments:   - uint8_t msg[]: output message byte array (of KEM_MSGBYTES bytes)
*              - poly *c: pointer to input ciphertext polynomial
*              - poly_f1 *f1: pointer to input secret polynomial f1
**************************************************/
int poly_decode_to_msg(uint8_t msg[KEM_MSGBYTES], poly *c, poly_f1 *f1) {
    unsigned int i;
    poly_f1 mf1;
    poly_f1_u64 mf1_packed, f1_packed, m_packed;

    poly_sub_halfq(c);

    for (i = 0; i < N / 2; i++) {
        uint16_t u0 = (uint16_t)c->coeffs[i];
        uint16_t u1 = (uint16_t)c->coeffs[i + N / 2];

        uint16_t a0 = (u0 ^ -(u0 >> 15)) + (u0 >> 15);
        uint16_t a1 = (u1 ^ -(u1 >> 15)) + (u1 >> 15);

        mf1.coeffs[i] = (int16_t)((a0 + a1 - (uint16_t)((Q - 1) / 2)) >> 15);
    }

    f1_pack(&mf1_packed, &mf1);
    f1_pack(&f1_packed, f1);
    int rc = f1u64_mul_ring(&m_packed, &mf1_packed, &f1_packed);

    if (rc == 0)
        for (i = 0; i < KEM_MSGBYTES; i++)
            msg[i] = (uint8_t)(m_packed.w[i >> 3] >> ((i & 7) << 3));
    pqc_secure_clear(&mf1, sizeof(mf1));
    pqc_secure_clear(&mf1_packed, sizeof(mf1_packed));
    pqc_secure_clear(&f1_packed, sizeof(f1_packed));
    pqc_secure_clear(&m_packed, sizeof(m_packed));
    return rc;
}
