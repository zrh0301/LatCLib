/* MAMBA-Frost-128 (NGCC kem-20), AES128-for-A / E8 / ICCS pseudoXOF.
 * Specification and original E8 codec: MAMBA-Frost submission, source snapshot
 * ngcc-dev/ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * The 512x512 public matrix is generated eight rows at a time. All call state
 * is private, every XOF/RNG failure propagates, and outputs commit on success.
 * This implements only the submitted 128 profile, not higher security levels.
 * No claim of a complete constant-time audit or security proof is made.
 */
#include "frost.h"
#include "ngcc/auxfunc.h"
#include "sym/aes.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <stdlib.h>
#include <string.h>

#define N 512
#define R 8
#define NR (N * R)
#define QMASK 32767u
#define PK_PACKED 5120
#define CT_U_PACKED 5120
#define SK_PACKED 1536
#define SK_PK SK_PACKED
#define SK_HASH (SK_PK + PQC_FROST_PK_BYTES)
#define SK_Z (SK_HASH + 32)
#define PARAMS_LOGQ 15
#define PARAMS_EXTRACTED_BITS 2
#define PARAMS_NBAR_R R
#define PARAMS_NBAR_S R
#define BYTES_MU 16
#include "frost_e8.h"

typedef struct {
    uint16_t secret[NR], ephemeral[NR], b[NR], u[NR];
    uint16_t check_u[NR];
    uint16_t v[R * R], check_v[R * R], message[R * R];
    uint8_t pk[PQC_FROST_PK_BYTES], sk[PQC_FROST_SK_BYTES];
    uint8_t ct[PQC_FROST_CT_BYTES], ss[16];
    uint8_t random[80], g_in[80], g_out[48], seed_in[33];
    uint8_t final[PQC_FROST_CT_BYTES + 16];
    uint8_t xof_bytes[NR * 2];
} frost_work;

static int xof(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    return pseudoXOF((unsigned long long)outlen * 8, in,
                     (unsigned long long)inlen * 8, out);
}

/* Frost packing is MSB-first, unlike the existing little-endian polynomial
 * formats. Keep this protocol-specific encoding in the algorithm layer. */
static void pack(uint8_t *out, const uint16_t *in, size_t n, unsigned width)
{
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t j = 0;
    for (size_t i = 0; i < n; ++i) {
        accumulator = (accumulator << width) | (in[i] & ((1u << width) - 1u));
        bits += width;
        while (bits >= 8) {
            bits -= 8;
            out[j++] = (uint8_t)(accumulator >> bits);
        }
    }
}

static void unpack(uint16_t *out, const uint8_t *in, size_t n, unsigned width)
{
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t j = 0;
    for (size_t i = 0; i < n; ++i) {
        while (bits < width) {
            accumulator = (accumulator << 8) | in[j++];
            bits += 8;
        }
        bits -= width;
        out[i] = (uint16_t)((accumulator >> bits) & ((1u << width) - 1u));
    }
}

static int sample(frost_work *w, uint16_t *out, const uint8_t seed[32], uint8_t domain)
{
    w->seed_in[0] = domain;
    memcpy(w->seed_in + 1, seed, 32);
    if (xof(w->xof_bytes, NR * 2, w->seed_in, 33) != 0)
        return -1;
    for (size_t i = 0; i < NR; ++i) {
        /* The submitted eta=2 sampler uses the low four bits of each LE word. */
        uint32_t x = w->xof_bytes[2 * i];
        out[i] = (uint16_t)((x & 1u) + ((x >> 1) & 1u) -
                           ((x >> 2) & 1u) - ((x >> 3) & 1u));
    }
    return 0;
}

static int dither(frost_work *w, uint16_t *out, const uint16_t *in,
                  size_t n, const uint8_t seed[32], uint8_t domain,
                  unsigned width, int reconstruct)
{
    const unsigned shift = 15 - width;
    const uint32_t mask = (1u << shift) - 1u;
    w->seed_in[0] = domain;
    memcpy(w->seed_in + 1, seed, 32);
    if (xof(w->xof_bytes, n * 2, w->seed_in, 33) != 0)
        return -1;
    for (size_t i = 0; i < n; ++i) {
        uint32_t d = (w->xof_bytes[2 * i] | (uint32_t)w->xof_bytes[2 * i + 1] << 8) & mask;
        if (reconstruct) /* Public operation choice, never secret-derived. */
            out[i] = (uint16_t)(((uint32_t)in[i] << shift) - d) & QMASK;
        else
            out[i] = (uint16_t)((((in[i] & QMASK) + d + (1u << (shift - 1))) >> shift) & ((1u << width) - 1));
    }
    return 0;
}

static void expand_rows(uint16_t a[8 * N], const uint8_t seed[32], size_t row)
{
    uint8_t input[8 * N * 2] = {0}, output[8 * N * 2];
    for (size_t r = 0; r < 8; ++r) {
        for (size_t c = 0; c < N; c += 8) {
            size_t offset = 2 * (r * N + c);
            input[offset] = (uint8_t)(row + r);
            input[offset + 1] = (uint8_t)((row + r) >> 8);
            input[offset + 2] = (uint8_t)c;
            input[offset + 3] = (uint8_t)(c >> 8);
        }
    }
    /* AES128 uses the first 16 seed bytes exactly as the submitted KAT. */
    AES128_ECB(seed, input, output, sizeof(input));
    for (size_t i = 0; i < 8 * N; ++i)
        a[i] = (uint16_t)(output[2 * i] | (uint16_t)output[2 * i + 1] << 8);
}

/* S is stored transposed as eight rows of 512 coefficients. All sums use
 * unsigned arithmetic; modulo 2^16 accumulation preserves modulo 2^15. */
static void matrix_as(uint16_t out[NR], const uint16_t s[NR], const uint8_t seed[32])
{
    uint16_t a[8 * N];
    for (size_t base = 0; base < N; base += 8) {
        expand_rows(a, seed, base);
        for (size_t r = 0; r < 8; ++r) {
            for (size_t k = 0; k < R; ++k) {
                uint32_t sum = 0;
                for (size_t j = 0; j < N; ++j)
                    sum += (uint32_t)a[r * N + j] * s[k * N + j];
                out[(base + r) * R + k] = (uint16_t)sum & QMASK;
            }
        }
    }
}

static void matrix_sa(uint16_t out[NR], const uint16_t s[NR], const uint8_t seed[32])
{
    uint16_t a[8 * N];
    memset(out, 0, NR * sizeof(*out));
    for (size_t base = 0; base < N; base += 8) {
        expand_rows(a, seed, base);
        for (size_t k = 0; k < R; ++k) {
            for (size_t r = 0; r < 8; ++r) {
                uint32_t coefficient = s[k * N + base + r];
                for (size_t j = 0; j < N; ++j)
                    out[k * N + j] = (uint16_t)(out[k * N + j] + coefficient * a[r * N + j]);
            }
        }
    }
}

static void matrix_small(uint16_t out[R * R], const uint16_t a[NR],
                         const uint16_t b[NR], int b_transposed)
{
    for (size_t r = 0; r < R; ++r) {
        for (size_t c = 0; c < R; ++c) {
            uint32_t sum = 0;
            for (size_t i = 0; i < N; ++i)
                sum += (uint32_t)a[r * N + i] * b[b_transposed ? c * N + i : i * R + c];
            out[r * R + c] = (uint16_t)sum & QMASK;
        }
    }
}

static void release(frost_work *w)
{
    pqc_secure_clear(w, sizeof(*w));
    free(w);
}

int pqc_frost_keypair_rng(uint8_t *pk, uint8_t *sk, pqc_rng_func rng, void *ctx)
{
    int result = -1;
    if (pk == NULL || sk == NULL)
        return -1;
    frost_work *w = malloc(sizeof(*w));
    if (w == NULL)
        return -1;
    if (pqc_randombytes(w->random, 80, rng, ctx) != 0 ||
        xof(w->pk, 32, w->random + 48, 32) != 0 ||
        sample(w, w->secret, w->random + 16, 0x5f) != 0)
        goto done;
    matrix_as(w->b, w->secret, w->pk);
    if (dither(w, w->b, w->b, NR, w->pk, 0xa1, 10, 0) != 0)
        goto done;
    pack(w->pk + 32, w->b, NR, 10);
    pack(w->sk, w->secret, NR, 3);
    memcpy(w->sk + SK_PK, w->pk, PQC_FROST_PK_BYTES);
    memcpy(w->sk + SK_Z, w->random, 16);
    if (xof(w->sk + SK_HASH, 32, w->pk, PQC_FROST_PK_BYTES) != 0)
        goto done;
    memcpy(pk, w->pk, PQC_FROST_PK_BYTES);
    memcpy(sk, w->sk, PQC_FROST_SK_BYTES);
    result = 0;
done:
    release(w);
    return result;
}

/* Derive and encode an encryption from (H(pk),mu,salt). Also used by decaps. */
static int encrypt(frost_work *w, const uint8_t *pk)
{
    if (xof(w->g_out, 48, w->g_in, 80) != 0 ||
        sample(w, w->ephemeral, w->g_out, 0x96) != 0)
        return -1;
    matrix_sa(w->check_u, w->ephemeral, pk);
    if (dither(w, w->check_u, w->check_u, NR, w->g_in + 48, 0xb1, 10, 0) != 0)
        return -1;
    pack(w->ct, w->check_u, NR, 10);
    unpack(w->b, pk + 32, NR, 10);
    if (dither(w, w->b, w->b, NR, pk, 0xa1, 10, 1) != 0)
        return -1;
    matrix_small(w->check_v, w->ephemeral, w->b, 0);
    frost_e8_encode_u16(w->message, w->g_in + 32);
    for (size_t i = 0; i < R * R; ++i)
        w->check_v[i] = (uint16_t)(w->check_v[i] + w->message[i]) & QMASK;
    if (dither(w, w->check_v, w->check_v, R * R, w->g_in + 48, 0xc1, 5, 0) != 0)
        return -1;
    pack(w->ct + CT_U_PACKED, w->check_v, R * R, 5);
    memcpy(w->ct + PQC_FROST_CT_BYTES - 32, w->g_in + 48, 32);
    return 0;
}

int pqc_frost_encaps_rng(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                        pqc_rng_func rng, void *ctx)
{
    int result = -1;
    if (ct == NULL || ss == NULL || pk == NULL)
        return -1;
    frost_work *w = malloc(sizeof(*w));
    if (w == NULL)
        return -1;
    if (xof(w->g_in, 32, pk, PQC_FROST_PK_BYTES) != 0 ||
        pqc_randombytes(w->g_in + 32, 48, rng, ctx) != 0 || encrypt(w, pk) != 0)
        goto done;
    memcpy(w->final, w->ct, PQC_FROST_CT_BYTES);
    memcpy(w->final + PQC_FROST_CT_BYTES, w->g_out + 32, 16);
    if (xof(w->ss, 16, w->final, sizeof(w->final)) != 0)
        goto done;
    memcpy(ct, w->ct, PQC_FROST_CT_BYTES);
    memcpy(ss, w->ss, 16);
    result = 0;
done:
    release(w);
    return result;
}

int pqc_frost_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    int result = -1;
    if (ss == NULL || ct == NULL || sk == NULL)
        return -1;
    frost_work *w = malloc(sizeof(*w));
    if (w == NULL)
        return -1;
    unpack(w->secret, sk, NR, 3);
    for (size_t i = 0; i < NR; ++i)
        w->secret[i] = (uint16_t)((w->secret[i] ^ 4u) - 4u);
    unpack(w->u, ct, NR, 10);
    unpack(w->v, ct + CT_U_PACKED, R * R, 5);
    const uint8_t *salt = ct + PQC_FROST_CT_BYTES - 32;
    if (dither(w, w->u, w->u, NR, salt, 0xb1, 10, 1) != 0 ||
        dither(w, w->v, w->v, R * R, salt, 0xc1, 5, 1) != 0)
        goto done;
    matrix_small(w->message, w->u, w->secret, 1);
    for (size_t i = 0; i < R * R; ++i)
        w->message[i] = (uint16_t)(w->v[i] - w->message[i]) & QMASK;
    frost_e8_decode_u16(w->g_in + 32, w->message);
    memcpy(w->g_in, sk + SK_HASH, 32);
    memcpy(w->g_in + 48, salt, 32);
    if (encrypt(w, sk + SK_PK) != 0)
        goto done;
    memcpy(w->final, ct, PQC_FROST_CT_BYTES);
    memcpy(w->final + PQC_FROST_CT_BYTES, sk + SK_Z, 16);
    pqc_ct_select(w->final + PQC_FROST_CT_BYTES, w->g_out + 32, 16,
                  (uint8_t)pqc_ct_equal(ct, w->ct, PQC_FROST_CT_BYTES));
    if (xof(w->ss, 16, w->final, sizeof(w->final)) != 0)
        goto done;
    memcpy(ss, w->ss, 16);
    result = 0;
done:
    release(w);
    return result;
}

static int keypair(uint8_t *pk, uint8_t *sk)
{
    return pqc_frost_keypair_rng(pk, sk, NULL, NULL);
}
static int encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    return pqc_frost_encaps_rng(ct, ss, pk, NULL, NULL);
}
const pqc_kem *pqc_ngcc_frost_algorithm(void)
{
    static const pqc_kem algorithm = {
        "MAMBA-Frost-128", PQC_FROST_PK_BYTES, PQC_FROST_SK_BYTES,
        PQC_FROST_CT_BYTES, PQC_FROST_SS_BYTES, keypair, encaps, pqc_frost_decaps
    };
    return &algorithm;
}
