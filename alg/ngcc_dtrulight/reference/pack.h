/* DTRU-Light, NGCC kem-14; derived from the submitted reference implementation
 * at ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * ICCS supplies submission software without a warranty of uninterrupted/error-free
 * operation and takes no responsibility for use for other purposes. No separate
 * permissive candidate license was present in the archived source tree.
 * Adapted to shared LatCLib field, polynomial, packing and RNG/hash operators. */
#include "../namespace.h"
#ifndef PQC_DTRULIGHT_PACK_H
#define PQC_DTRULIGHT_PACK_H

#include <stdint.h>
#include "poly.h"
#include "params.h"

void pack_pk(unsigned char *r, const poly *a);
void unpack_pk(poly *r, const unsigned char *a);

void pack_sk(unsigned char *r, const poly *a);
void unpack_sk(poly *r, const unsigned char *a);

// void pack_sk_f(unsigned char *r, const poly *a);
// void unpack_sk_f(poly *r, const unsigned char *a);

void pack_ct(unsigned char *r, const poly *a);
void unpack_decompress_ct(poly *r, const unsigned char *a);

#endif