#ifndef PQC_FLIT_POLY_H
#define PQC_FLIT_POLY_H
#include <stdint.h>
#include "params.h"
typedef struct { int16_t coeffs[N]; } poly;
#define poly_freeze KEM_NAMESPACE(poly_freeze)
#define poly_ntt KEM_NAMESPACE(poly_ntt)
#define poly_invntt_tomont KEM_NAMESPACE(poly_invntt_tomont)
#define poly_basemul_montgomery KEM_NAMESPACE(poly_basemul_montgomery)
#define poly_baseinv KEM_NAMESPACE(poly_baseinv)
#define poly_tomont KEM_NAMESPACE(poly_tomont)
#define poly_add KEM_NAMESPACE(poly_add)
#define poly_sub_halfq KEM_NAMESPACE(poly_sub_halfq)
#define poly_compress_and_pack KEM_NAMESPACE(poly_compress_and_pack)
#define poly_unpack_and_decompress KEM_NAMESPACE(poly_unpack_and_decompress)
#define poly_to_bytes KEM_NAMESPACE(poly_to_bytes)
#define poly_from_bytes KEM_NAMESPACE(poly_from_bytes)
#define poly_from_msg KEM_NAMESPACE(poly_from_msg)
#define poly_sample KEM_NAMESPACE(poly_sample)
void poly_freeze(poly *r);
void poly_ntt(poly *r);
void poly_invntt_tomont(poly *r);
void poly_basemul_montgomery(poly *r, const poly *a, const poly *b);
int poly_baseinv(poly *r, const poly *a);
void poly_tomont(poly *r);
void poly_add(poly *r, const poly *a, const poly *b);
void poly_sub_halfq(poly *r);
void poly_compress_and_pack(uint8_t r[512], poly *a);
void poly_unpack_and_decompress(poly *r, const uint8_t a[512]);
void poly_to_bytes(uint8_t r[615], const poly *a);
void poly_from_bytes(poly *r, const uint8_t a[615]);
void poly_from_msg(poly *r, const uint8_t msg[32]);
/* wide = 0 selects P(+/-1)=1/8; wide = 1 selects P(+/-1)=5/16. */
int poly_sample(poly *r, const uint8_t seed[32], uint8_t nonce, int wide);
#endif
