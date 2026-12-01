/* NTRE-128 reference, NGCC kem-27; ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043. Adapted for shared LatCLib kernels. */
#ifndef PQC_NTRE_NTT_H
#define PQC_NTRE_NTT_H

#include <stdint.h>
#define zetas pqc_ntre_zetas
#define base_zetas pqc_ntre_base_zetas
#define ntt pqc_ntre_ntt
#define invntt pqc_ntre_invntt
#define baseinv pqc_ntre_baseinv
#define basemul pqc_ntre_basemul
#define basemul_add pqc_ntre_basemul_add

#include "params.h"

extern const int16_t zetas[216];
extern const int16_t base_zetas[108];

void ntt(int16_t r[NTRE_N]);
void invntt(int16_t r[NTRE_N]);

int  baseinv(int16_t r[3], const int16_t a[3], int16_t zeta);
void basemul(int16_t r[3], const int16_t a[3], const int16_t b[3], int16_t zeta);
void basemul_add(int16_t r[3], const int16_t a[3], const int16_t b[3], const int16_t c[3], int16_t zeta);

#endif
