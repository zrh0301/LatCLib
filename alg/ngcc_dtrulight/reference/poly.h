/* DTRU-Light, NGCC kem-14; derived from the submitted reference implementation
 * at ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * ICCS supplies submission software without a warranty of uninterrupted/error-free
 * operation and takes no responsibility for use for other purposes. No separate
 * permissive candidate license was present in the archived source tree.
 * Adapted to shared LatCLib field, polynomial, packing and RNG/hash operators. */
#include "../namespace.h"
#ifndef PQC_DTRULIGHT_POLY_H
#define PQC_DTRULIGHT_POLY_H

#include <stdint.h>
#include "params.h"

typedef struct
{
  int16_t coeffs[DTRU_N];
} poly;

void poly_reduce(poly *a);
void poly_freeze(poly *a);
void poly_add(poly *c, const poly *a, const poly *b);
void poly_multi_p(poly *b, const poly *a);

void poly_sample_keygen_f(poly *a, const unsigned char *buf);
void poly_sample_keygen_g(poly *a, const unsigned char *buf);
void poly_sample_enc_r(poly *a, const unsigned char *buf);
void poly_sample_enc_e(poly *a, const unsigned char *buf);

void poly_ntt(poly *b);
void poly_invntt(poly *b);    
void poly_basemul(poly *c, const poly *a, const poly *b); 
int poly_baseinv(poly *b, const poly *a);

void poly_encode_compress(poly *c,
                          const poly *sigma,
                          const unsigned char *msg);
void poly_decode(unsigned char *msg,
                 const poly *cf);  
#endif
