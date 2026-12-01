/* Adapted from Rudraksh2 NGCC kem-34, reference lwekem128,
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * Submitted q=3329, n=64, rank=9, Minal beta=220 profile. */
#ifndef MINAL_H
#define MINAL_H

#include <stdint.h>
#define minal_b2_code_encode pqc_rudraksh_ref_minal_b2_code_encode
#define minal_b2_code_decode pqc_rudraksh_ref_minal_b2_code_decode
#define get_distance_sqr_to_codeword pqc_rudraksh_ref_get_distance_sqr_to_codeword

void minal_b2_code_encode (int16_t codeword[], uint8_t msg_bits[]);
uint16_t minal_b2_code_decode (int16_t target[]);

#endif
