/* Scloudplus-128-AES-packed10, NGCC kem-35.
 * Protocol/codec source: ngcc-dev/ngcc-harness
 * 12facd9ffd2909f546b04cef427d425f5d615043.
 * Only the non-rejection BD4/BD2 128 profile is implemented. High-parameter
 * rejection-sampler timing attacks are not repaired by this parameter choice.
 * No complete constant-time audit or physical side-channel protection claimed.
 */
#include "scloud.h"
#include "sym/aes.h"
#include "sym/keccak.h"
#include "poly/poly16.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <stdlib.h>
#include <string.h>

#define SC_N 608
#define SC_R 8
#define SC_NR (SC_N * SC_R)
#define SC_PK_MATRIX 6080
#define SC_SK_PACKED 1216
#define SC_SK_HASH (SC_SK_PACKED + PQC_SCLOUD_PK_BYTES)
#define SC_SK_Z (SC_SK_HASH + 64)
#define SC_ROW_BLOCKS 48
#define SC_ROW_BYTES (SC_ROW_BLOCKS * 16)
#include "scloud_codec.h"

typedef struct {
    uint16_t secret[SC_NR], b[SC_NR], u[SC_NR];
    uint16_t v[64], message[64], a_row[SC_N];
    uint8_t aes_rows[8 * SC_ROW_BYTES], sample_bytes[SC_NR / 2];
    uint8_t pk[PQC_SCLOUD_PK_BYTES], sk[PQC_SCLOUD_SK_BYTES];
    uint8_t ct[PQC_SCLOUD_CT_BYTES], ss[16];
    uint8_t alpha[64], seeds[144], g_in[80], g_out[128];
    uint8_t k_input[64 + PQC_SCLOUD_CT_BYTES];
} scloud_work;

static void release(scloud_work *w)
{
    pqc_secure_clear(w, sizeof(*w));
    free(w);
}

/* F/G/K are label-prefixed SHAKE256; H is label-prefixed SHA3-512.
 * All use the shared incremental Keccak implementation, without allocations. */
static int labeled_hash(uint8_t *out, size_t outlen, uint8_t label,
                        const uint8_t *in, size_t inlen)
{
    KECCAK1600_CTX state;
    int ok = sha3_init(&state, label == 0x48 ? 0x06 : 0x1f,
                      label == 0x48 ? 512 : 256);
    if (ok) ok = sha3_update(&state, &label, 1);
    if (ok) ok = sha3_update(&state, in, inlen);
    if (ok) {
        if (label == 0x48) ok = sha3_final(out, &state);
        else {
            shake_xof_final(&state);
            shake_squeeze(&state, out, outlen);
        }
    }
    pqc_secure_clear(&state, sizeof(state));
    return ok ? 0 : -1;
}

static int sample(scloud_work *w, uint16_t *first, size_t n,
                  uint16_t *second, size_t tail, const uint8_t seed[64], int bd4)
{
    KECCAK1600_CTX state;
    size_t bytes = bd4 ? (n + tail) / 2 : (n + tail) / 4;
    int ok = sha3_init(&state, 0x1f, 128);
    if (ok) ok = sha3_update(&state, seed, 64);
    if (ok) {
        shake_xof_final(&state);
        shake_squeeze(&state, w->sample_bytes, bytes);
        for (size_t i = 0; i < n + tail; ++i) {
            uint32_t x = w->sample_bytes[bd4 ? i / 2 : i / 4];
            uint16_t a, b, value;
            if (bd4) {
                x = (x >> (4 * (i % 2))) & 15u;
                a = (uint16_t)(((x & 3u) - 1u) >> 31);
                b = (uint16_t)(((x >> 2) - 1u) >> 31);
            } else {
                x >>= 2 * (i % 4);
                a = (uint16_t)((x >> 1) & 1u);
                b = (uint16_t)(x & 1u);
            }
            value = (uint16_t)(a - b);
            if (i < n) first[i] = value;
            else second[i - n] = value;
        }
    }
    pqc_secure_clear(&state, sizeof(state));
    return ok ? 0 : -1;
}

/* Corresponding signed/unsigned types may alias in C. Shared packing retains
 * low bits, exactly matching Pack10 and two-bit ShortPack. */
static void pack(uint8_t *out, const uint16_t *in, size_t n, unsigned bits)
{
    fp16_poly_encode(out, (const int16_t *)in, n, bits);
}
static void unpack(uint16_t *out, const uint8_t *in, size_t n, unsigned bits)
{
    fp16_poly_decode((int16_t *)out, in, n, bits);
}

/* Eight rows per AES call amortize key expansion. The submitted counter is
 * LE32(row*48 + block) || 0^96; each padded row consumes exactly 48 blocks. */
static void matrix_public(scloud_work *w, uint16_t *out,
                          const uint16_t *s, const uint8_t seed[16], int left)
{
    for (size_t first = 0; first < SC_N; first += 8) {
        memset(w->aes_rows, 0, sizeof(w->aes_rows));
        for (size_t j = 0; j < 8 * SC_ROW_BLOCKS; ++j) {
            uint32_t ctr = (uint32_t)(first * SC_ROW_BLOCKS + j);
            for (unsigned k = 0; k < 4; ++k)
                w->aes_rows[16 * j + k] = (uint8_t)(ctr >> (8 * k));
        }
        AES128_ECB(seed, w->aes_rows, w->aes_rows, sizeof(w->aes_rows));
        for (size_t i = 0; i < 8; ++i) {
            unpack(w->a_row, w->aes_rows + i * SC_ROW_BYTES, SC_N, 10);
            size_t row = first + i;
            if (left) {
                for (size_t k = 0; k < SC_R; ++k) {
                    uint32_t x = s[k * SC_N + row];
                    for (size_t j = 0; j < SC_N; ++j)
                        out[k * SC_N + j] = (uint16_t)(out[k * SC_N + j] + x * w->a_row[j]);
                }
            } else {
                for (size_t k = 0; k < SC_R; ++k) {
                    uint32_t sum = 0;
                    for (size_t j = 0; j < SC_N; ++j)
                        sum += (uint32_t)w->a_row[j] * s[k * SC_N + j];
                    out[row * SC_R + k] = (uint16_t)(out[row * SC_R + k] + sum);
                }
            }
        }
    }
}

static void matrix_small(uint16_t out[64], const uint16_t *a,
                         const uint16_t *b, int transposed_b)
{
    for (size_t i = 0; i < SC_R; ++i)
        for (size_t j = 0; j < SC_R; ++j) {
            uint32_t sum = 0;
            for (size_t k = 0; k < SC_N; ++k)
                sum += (uint32_t)a[i * SC_N + k] * b[transposed_b ? j * SC_N + k : k * SC_R + j];
            out[i * SC_R + j] = (uint16_t)(out[i * SC_R + j] + sum);
        }
}

/* g_in already contains message || H(pk). This routine preserves g_in. */
static int encrypt(scloud_work *w, const uint8_t *pk)
{
    if (labeled_hash(w->g_out, 128, 0x47, w->g_in, 80) ||
        labeled_hash(w->seeds, 128, 0x46, w->g_out, 64) ||
        sample(w, w->secret, SC_NR, NULL, 0, w->seeds, 1) ||
        sample(w, w->u, SC_NR, w->v, 64, w->seeds + 64, 0)) return -1;
    msg_encode(w->g_in, w->message);
    matrix_public(w, w->u, w->secret, pk + SC_PK_MATRIX, 1);
    pack(w->ct, w->u, SC_NR, 10);
    unpack(w->b, pk, SC_NR, 10);
    matrix_small(w->v, w->secret, w->b, 0);
    for (size_t i = 0; i < 64; ++i)
        w->v[i] = (uint16_t)(w->v[i] + w->message[i]);
    pack(w->ct + SC_PK_MATRIX, w->v, 64, 10);
    return 0;
}

int pqc_scloud_keypair_rng(uint8_t *pk, uint8_t *sk, pqc_rng_func rng, void *ctx)
{
    if (pk == NULL || sk == NULL) return -1;
    scloud_work *w = malloc(sizeof(*w));
    if (w == NULL) return -1;
    int rc = -1;
    /* Preserve the official two separate DRNG requests: z, then alpha. */
    if (pqc_randombytes(w->sk + SC_SK_Z, 64, rng, ctx) ||
        pqc_randombytes(w->alpha, 64, rng, ctx) ||
        labeled_hash(w->seeds, 144, 0x46, w->alpha, 64) ||
        sample(w, w->secret, SC_NR, NULL, 0, w->seeds + 16, 1) ||
        sample(w, w->b, SC_NR, NULL, 0, w->seeds + 80, 0)) goto done;
    matrix_public(w, w->b, w->secret, w->seeds, 0);
    pack(w->pk, w->b, SC_NR, 10);
    memcpy(w->pk + SC_PK_MATRIX, w->seeds, 16);
    pack(w->sk, w->secret, SC_NR, 2);
    memcpy(w->sk + SC_SK_PACKED, w->pk, PQC_SCLOUD_PK_BYTES);
    if (labeled_hash(w->sk + SC_SK_HASH, 64, 0x48, w->pk, PQC_SCLOUD_PK_BYTES)) goto done;
    memcpy(pk, w->pk, PQC_SCLOUD_PK_BYTES);
    memcpy(sk, w->sk, PQC_SCLOUD_SK_BYTES);
    rc = 0;
done:
    release(w);
    return rc;
}

int pqc_scloud_encaps_rng(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                        pqc_rng_func rng, void *ctx)
{
    if (ct == NULL || ss == NULL || pk == NULL) return -1;
    scloud_work *w = malloc(sizeof(*w));
    if (w == NULL) return -1;
    int rc = -1;
    if (pqc_randombytes(w->g_in, 16, rng, ctx) ||
        labeled_hash(w->g_in + 16, 64, 0x48, pk, PQC_SCLOUD_PK_BYTES) ||
        encrypt(w, pk)) goto done;
    memcpy(w->k_input, w->g_out + 64, 64);
    memcpy(w->k_input + 64, w->ct, PQC_SCLOUD_CT_BYTES);
    if (labeled_hash(w->ss, 16, 0x4b, w->k_input, sizeof(w->k_input))) goto done;
    memcpy(ct, w->ct, PQC_SCLOUD_CT_BYTES);
    memcpy(ss, w->ss, 16);
    rc = 0;
done:
    release(w);
    return rc;
}

int pqc_scloud_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    if (ss == NULL || ct == NULL || sk == NULL) return -1;
    scloud_work *w = malloc(sizeof(*w));
    if (w == NULL) return -1;
    int rc = -1;
    unpack(w->secret, sk, SC_NR, 2);
    for (size_t i = 0; i < SC_NR; ++i)
        w->secret[i] = (uint16_t)((w->secret[i] ^ 2u) - 2u);
    unpack(w->u, ct, SC_NR, 10);
    memset(w->v, 0, sizeof(w->v));
    matrix_small(w->v, w->u, w->secret, 1);
    unpack(w->message, ct + SC_PK_MATRIX, 64, 10);
    for (size_t i = 0; i < 64; ++i)
        w->message[i] = (uint16_t)(w->message[i] - w->v[i]) & 1023u;
    msg_decode(w->message, w->g_in);
    memcpy(w->g_in + 16, sk + SC_SK_HASH, 64);
    if (encrypt(w, sk + SC_SK_PACKED)) goto done;
    memcpy(w->k_input, sk + SC_SK_Z, 64);
    pqc_ct_select(w->k_input, w->g_out + 64, 64,
                  (uint8_t)pqc_ct_equal(ct, w->ct, PQC_SCLOUD_CT_BYTES));
    memcpy(w->k_input + 64, ct, PQC_SCLOUD_CT_BYTES);
    if (labeled_hash(w->ss, 16, 0x4b, w->k_input, sizeof(w->k_input))) goto done;
    memcpy(ss, w->ss, 16);
    rc = 0;
done:
    release(w);
    return rc;
}

static int keypair(uint8_t *pk, uint8_t *sk)
{ return pqc_scloud_keypair_rng(pk, sk, NULL, NULL); }
static int encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{ return pqc_scloud_encaps_rng(ct, ss, pk, NULL, NULL); }
const pqc_kem *pqc_ngcc_scloud_algorithm(void)
{
    static const pqc_kem algorithm = {
        "Scloudplus-128-AES-packed10", PQC_SCLOUD_PK_BYTES, PQC_SCLOUD_SK_BYTES,
        PQC_SCLOUD_CT_BYTES, PQC_SCLOUD_SS_BYTES, keypair, encaps, pqc_scloud_decaps
    };
    return &algorithm;
}
