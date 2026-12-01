#include "math.h"
void pqc_nev_poly_tobytes(uint8_t *r, const poly *a)
{ pqc_nev_r1_poly_tobytes(r, a); }

void pqc_nev_poly_frombytes(poly *r, const uint8_t *a)
{ pqc_nev_r1_poly_frombytes(r, a); }

void pqc_nev_poly_tomsg(uint8_t msg[16], const poly *x)
{ pqc_nev_r1_poly_tomsg(msg, x); }

int pqc_nev_poly_canonical(const uint8_t encoded[672])
{ return pqc_nev_r1_poly_canonical(encoded); }
