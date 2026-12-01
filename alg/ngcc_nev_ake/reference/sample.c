#include "math.h"
void pqc_nev_cbd1(int16_t *a, const uint8_t *buf)
{ pqc_nev_r1_cbd1(a, buf); }

void pqc_nev_cbd2(int16_t *r, const uint8_t *buf)
{ pqc_nev_r1_cbd2(r, buf); }

void pqc_nev_cbd3(int16_t r[512], const uint8_t *buf)
{ pqc_nev_r1_cbd3(r, buf); }

int pqc_nev_poly_binomial_dist3(poly *r, const uint8_t seed[16], uint8_t nonce)
{ return pqc_nev_r1_poly_binomial_dist3(r, seed, nonce); }

int pqc_nev_get_noisem_cbd3(poly *r, const uint8_t msg[16], const uint8_t seed[16], uint8_t nonce)
{ return pqc_nev_r1_get_noisem_cbd3(r, msg, seed, nonce); }
