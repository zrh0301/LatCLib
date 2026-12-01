/* FLIT128, NGCC kem-15; derived from the submitted SM3 reference at
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043. ICCS supplies
 * submission software without warranty and disclaims responsibility for other
 * uses. No separate permissive candidate license was present in the archive.
 * Common field, transform, packing and hash operators are provided by LatCLib. */
#include "poly.h"
#include "poly/poly16.h"
#include "poly/ring769.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>
static const fp16_ctx field = {769, 64769, 42, 19};

void poly_freeze(poly *r)
{
    fp16_poly_barrett(r->coeffs, N, &field);
    fp16_poly_caddq(r->coeffs, N, &field);
}
void poly_ntt(poly *r) { pqc_q769_ntt(r->coeffs); }
void poly_invntt_tomont(poly *r) { pqc_q769_invntt(r->coeffs); }
void poly_tomont(poly *r) { fp16_poly_tomont(r->coeffs, N, &field); }
void poly_basemul_montgomery(poly *r, const poly *a, const poly *b)
{
    for (unsigned i = 0; i < N / 8; ++i) {
        pqc_q769_basemul(r->coeffs + 8*i, a->coeffs + 8*i,
                         b->coeffs + 8*i, pqc_q769_zetas[64+i]);
        pqc_q769_basemul(r->coeffs + 8*i+4, a->coeffs + 8*i+4,
                         b->coeffs + 8*i+4, -pqc_q769_zetas[64+i]);
    }
}
int poly_baseinv(poly *r, const poly *a)
{
    int rc = 0;
    for (unsigned i = 0; i < N / 8; ++i) {
        rc |= pqc_q769_baseinv(r->coeffs+8*i, a->coeffs+8*i, pqc_q769_zetas[64+i]);
        rc |= pqc_q769_baseinv(r->coeffs+8*i+4, a->coeffs+8*i+4, -pqc_q769_zetas[64+i]);
    }
    return rc;
}
void poly_add(poly *r, const poly *a, const poly *b)
{ fp16_poly_add(r->coeffs, a->coeffs, b->coeffs, N); }
void poly_sub_halfq(poly *r)
{
    for (unsigned i = 0; i < N; ++i) r->coeffs[i] -= HALF_Q;
    poly_freeze(r);
    for (unsigned i = 0; i < N; ++i) {
        int16_t x = r->coeffs[i];
        r->coeffs[i] = x - (Q & ~((x - HALF_Q) >> 15));
    }
}
void poly_compress_and_pack(uint8_t r[512], poly *a)
{
    poly_freeze(a);
    fp16_poly_compress(r, a->coeffs, N, 8, &field);
}
void poly_unpack_and_decompress(poly *r, const uint8_t a[512])
{ fp16_poly_decompress(r->coeffs, a, N, 8, &field); }
void poly_from_msg(poly *r, const uint8_t msg[32])
{ fp16_poly_encode_repeated_bits(r->coeffs, msg, 32, 32, 2, &field); }

/* FLIT's radix-97 public-key encoding is distinct from a plain bit string. */
void poly_to_bytes(uint8_t r[615], const poly *a)
{
    for (unsigned i = 0; i < 102; ++i) {
        uint64_t high = 0, base = 1;
        uint32_t low = 0;
        for (unsigned j = 0; j < 5; ++j) {
            uint16_t c = (uint16_t)a->coeffs[5*i+j];
            low |= (uint32_t)(c & 7) << (3*j);
            high += (uint64_t)(c >> 3) * base;
            base *= 97;
        }
        uint64_t code = (high << 15) | low;
        for (unsigned j = 0; j < 6; ++j) r[6*i+j] = (uint8_t)(code >> (8*j));
    }
    fp16_poly_encode(r+612, a->coeffs+510, 2, 10);
}
void poly_from_bytes(poly *r, const uint8_t a[615])
{
    for (unsigned i = 0; i < 102; ++i) {
        uint64_t code = 0;
        for (unsigned j = 0; j < 6; ++j) code |= (uint64_t)a[6*i+j] << (8*j);
        uint32_t low = (uint32_t)(code & 0x7fff);
        uint64_t high = code >> 15;
        for (unsigned j = 0; j < 5; ++j) {
            r->coeffs[5*i+j] = (int16_t)(((high % 97) << 3) | ((low >> (3*j)) & 7));
            high /= 97;
        }
    }
    fp16_poly_decode(r->coeffs+510, a+612, 2, 10);
}
int poly_sample(poly *r, const uint8_t seed[32], uint8_t nonce, int wide)
{
    uint8_t input[33], buf[256];
    memcpy(input, seed, 32);
    input[32] = nonce;
    int rc = pseudoXOF((unsigned long long)(wide ? 256 : 192) * 8,
                       input, sizeof(input) * 8, buf);
    if (rc != 0) goto cleanup;
    if (wide) {
        for (unsigned i = 0; i < N; ++i) {
            uint16_t v = (buf[i/2] >> (4*(i%2))) & 15;
            uint16_t lt5 = (uint16_t)(v - 5) >> 15;
            uint16_t lt10 = (uint16_t)(v - 10) >> 15;
            r->coeffs[i] = (int16_t)lt5 - (int16_t)((lt5 ^ 1) & lt10);
        }
    } else {
        for (unsigned i = 0; i < N/8; ++i) {
            uint32_t w = (uint32_t)buf[3*i] | ((uint32_t)buf[3*i+1] << 8)
                       | ((uint32_t)buf[3*i+2] << 16);
            for (unsigned j = 0; j < 8; ++j) {
                uint16_t v = (w >> (3*j)) & 7;
                uint16_t lt1 = (uint16_t)(v - 1) >> 15;
                uint16_t lt2 = (uint16_t)(v - 2) >> 15;
                r->coeffs[8*i+j] = (int16_t)((2*(int)lt1 - 1) * lt2);
            }
        }
    }
cleanup:
    pqc_secure_clear(input, sizeof(input));
    pqc_secure_clear(buf, sizeof(buf));
    return rc;
}
