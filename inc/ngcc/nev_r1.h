#ifndef PQC_NGCC_NEV_R1_H
#define PQC_NGCC_NEV_R1_H
#include "poly/ring1409.h"
#include "ngcc/rng.h"
/* Shared submitted NEV-R1 PKE, codec and sampler used by KEM and AKE.
 * Fixed sizes: polynomial672, message/coins16. Callers check sizes and
 * canonical encodings before use; pointers must be valid and nonoverlapping.
 * PKE returns 0/-1; keygen/encryption may partially write on primitive error,
 * so adapters must commit from temporaries. Secret scratch is erased. */
int pqc_nev_r1_pke_keypair(uint8_t pk[672],uint8_t sk[672],pqc_ngcc_rng *rng);
int pqc_nev_r1_pke_encrypt(uint8_t ct[672],const uint8_t msg[16],const uint8_t pk[672],const uint8_t coins[16]);
void pqc_nev_r1_pke_decrypt(uint8_t msg[16],const uint8_t ct[672],const uint8_t sk[672]);
void pqc_nev_r1_poly_add_vinv(pqc_q1409_poly *f);
void pqc_nev_r1_poly_extract(uint8_t *key, pqc_q1409_poly *m);
void pqc_nev_r1_poly_tobytes(uint8_t *r, const pqc_q1409_poly *a);
void pqc_nev_r1_poly_frombytes(pqc_q1409_poly *r, const uint8_t *a);
void pqc_nev_r1_poly_tomsg(uint8_t msg[16], const pqc_q1409_poly *x);
void pqc_nev_r1_cbd1(int16_t *a, const uint8_t *buf);
void pqc_nev_r1_cbd2(int16_t *r, const uint8_t *buf);
void pqc_nev_r1_cbd3(int16_t r[512], const uint8_t *buf);
int pqc_nev_r1_poly_binomial_dist3(pqc_q1409_poly *r, const uint8_t seed[16], uint8_t nonce);
int pqc_nev_r1_get_noisem_cbd3(pqc_q1409_poly *r, const uint8_t msg[16], const uint8_t seed[16], uint8_t nonce);
int pqc_nev_r1_poly_canonical(const uint8_t encoded[672]);
#endif
