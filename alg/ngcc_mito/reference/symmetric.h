/**
 * @file symmetric.h
 * @brief Header file of symmetric.c
 */

#ifndef MITO_SYMMETRIC_H
#define MITO_SYMMETRIC_H

#include <stdint.h>
#include "drng.h"
#include "auxfunc.h"
#include "parameters.h"
#include "data_structures.h"


int xof_init(DRNG_ctx *xof_ctx, const uint8_t *seed, uint32_t seed_size);
int xof_get_bytes(DRNG_ctx *xof_ctx, uint8_t *output, uint32_t output_size);

int hash_g(uint8_t *output, const uint8_t h_ek[SEED_BYTES], const uint8_t m[PARAM_K_BYTES], const uint8_t salt[SALT_BYTES]);
int hash_h(uint8_t *output, const uint8_t pk[PUBLIC_KEY_BYTES]);
int hash_i(uint8_t *output, const uint8_t *seed);
int hash_j(uint8_t *output, const uint8_t h_ek[SEED_BYTES], const uint8_t sigma[PARAM_K_BYTES], const ciphertext_kem_t *c_kem);

#endif  // MITO_SYMMETRIC_H
