#ifndef UNIFORM_H
#define UNIFORM_H

#include "parameters.h"
#include "ring.h"
#include "packing.h"

#ifdef __cplusplus
extern "C"
{
#endif

  int ring_uniform_public_x4(ring_element *r, int32_t bitlen, const unsigned char *seed, int32_t seed_len);
  int ring_uniform_secret_x4(ring_element *r, int32_t bitlen, const unsigned char *seed, int32_t seed_len);
  int ring_uniform_secret(ring_element *r, int32_t bitlen, const unsigned char *seed, int32_t seed_len);

#ifdef __cplusplus
}
#endif

#endif
