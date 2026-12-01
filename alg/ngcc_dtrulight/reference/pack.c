#include "pack.h"
#include "reduce.h"
#include "poly/poly16.h"
#include "util/secure_clear.h"
void pack_pk(unsigned char *r, const poly *a)
{ fp16_poly_encode(r, a->coeffs, DTRU_N, 10); }
void unpack_pk(poly *r, const unsigned char *a)
{ fp16_poly_decode(r->coeffs, a, DTRU_N, 10); }
void pack_sk(unsigned char *r, const poly *a)
{
    int16_t t[DTRU_N];
    for (size_t i = 0; i < DTRU_N; ++i) t[i] = DTRU_BOUND - a->coeffs[i];
    fp16_poly_encode(r, t, DTRU_N, 3);
    pqc_secure_clear(t, sizeof(t));
}
void unpack_sk(poly *r, const unsigned char *a)
{
    fp16_poly_decode(r->coeffs, a, DTRU_N, 3);
    for (size_t i = 0; i < DTRU_N; ++i) r->coeffs[i] = DTRU_BOUND - r->coeffs[i];
}
void pack_ct(unsigned char *r, const poly *a)
{ fp16_poly_encode(r, a->coeffs, DTRU_N, 8); }
void unpack_decompress_ct(poly *r, const unsigned char *a)
{ fp16_poly_decompress(r->coeffs, a, DTRU_N, 8, &pqc_dtrulight_field); }
