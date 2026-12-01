/* DTRU-Light, NGCC kem-14; derived from the submitted reference implementation
 * at ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * ICCS supplies submission software without a warranty of uninterrupted/error-free
 * operation and takes no responsibility for use for other purposes. No separate
 * permissive candidate license was present in the archived source tree.
 * Adapted to shared LatCLib field, polynomial, packing and RNG/hash operators. */
#include "../namespace.h"
#ifndef PQC_DTRULIGHT_NTT_H
#define PQC_DTRULIGHT_NTT_H

#include <stdint.h>

#define ROOT_DIMENSION 4

extern const int16_t zetas[128];
extern const int16_t zetas_inv[128];

void ntt(int16_t *a);
void invntt(int16_t *a);
void basemul(int16_t *c, const int16_t *a, const int16_t *b, const int16_t zeta);

#endif