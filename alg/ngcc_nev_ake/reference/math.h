#ifndef PQC_NEV_AKE_MATH_H
#define PQC_NEV_AKE_MATH_H
#include "ngcc/nev_r1.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
typedef pqc_q1409_poly poly;
#define montgomery_reduce pqc_q1409_montgomery_reduce
#define fqmul pqc_q1409_fqmul
#define barrett_reduce pqc_q1409_barrett_reduce
#define caddq pqc_q1409_caddq_scalar
int16_t pqc_nev_mont2_inv(int16_t a);
void pqc_nev_poly_caddq(poly *r);
void pqc_nev_poly_reduce(poly *r);
void pqc_nev_poly_add(poly *r, const poly *a, const poly *b);
void pqc_nev_poly_ntt(poly *r);
void pqc_nev_poly_invntt(poly *r);
void pqc_nev_poly_mont_mul(poly *r, const poly *a, const poly *b);
int pqc_nev_poly_mont2_inverse(poly *r, const poly *a);
int pqc_nev_poly_mont2_inverse_judge(const poly *a);
void pqc_nev_ntt(int16_t *a);
void pqc_nev_invntt(int16_t *a);
void pqc_nev_poly_add_vinv(poly *f);
void pqc_nev_poly_extract(uint8_t *key, poly *m);
void pqc_nev_poly_tobytes(uint8_t *r, const poly *a);
void pqc_nev_poly_frombytes(poly *r, const uint8_t *a);
void pqc_nev_poly_tomsg(uint8_t msg[16], const poly *x);
void pqc_nev_cbd1(int16_t *a, const uint8_t *buf);
void pqc_nev_cbd2(int16_t *r, const uint8_t *buf);
void pqc_nev_cbd3(int16_t r[512], const uint8_t *buf);
int pqc_nev_poly_binomial_dist3(poly *r, const uint8_t seed[16], uint8_t nonce);
int pqc_nev_get_noisem_cbd3(poly *r, const uint8_t msg[16], const uint8_t seed[16], uint8_t nonce);
int pqc_nev_poly_canonical(const uint8_t encoded[672]);
#endif
