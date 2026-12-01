#include "math.h"
int16_t pqc_nev_mont2_inv(int16_t a)
{ return pqc_q1409_mont2_inv(a); }

void pqc_nev_poly_caddq(poly *r)
{ pqc_q1409_caddq(r); }

void pqc_nev_poly_reduce(poly *r)
{ pqc_q1409_reduce(r); }

void pqc_nev_poly_add(poly *r, const poly *a, const poly *b)
{ pqc_q1409_add(r, a, b); }

void pqc_nev_poly_ntt(poly *r)
{ pqc_q1409_ntt512(r); }

void pqc_nev_poly_invntt(poly *r)
{ pqc_q1409_invntt512(r); }

void pqc_nev_poly_mont_mul(poly *r, const poly *a, const poly *b)
{ pqc_q1409_mont_mul(r, a, b); }

int pqc_nev_poly_mont2_inverse(poly *r, const poly *a)
{ return pqc_q1409_mont2_inverse(r, a); }

int pqc_nev_poly_mont2_inverse_judge(const poly *a)
{ return pqc_q1409_mont2_inverse_judge(a); }

void pqc_nev_poly_add_vinv(poly *f)
{ pqc_nev_r1_poly_add_vinv(f); }

void pqc_nev_poly_extract(uint8_t *key, poly *m)
{ pqc_nev_r1_poly_extract(key, m); }
