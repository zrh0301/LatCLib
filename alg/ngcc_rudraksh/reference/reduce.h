/* Adapted from Rudraksh2 NGCC kem-34, reference lwekem128,
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * Submitted q=3329, n=64, rank=9, Minal beta=220 profile. */
#ifndef REDUCE_H
#define REDUCE_H

#include "params.h"
#include <stdint.h>
#define montgomery_reduce pqc_rudraksh_ref_montgomery_reduce
#define barrett_reduce pqc_rudraksh_ref_barrett_reduce
#define modular_reduction pqc_rudraksh_ref_modular_reduction
#define freeze pqc_rudraksh_ref_freeze

static const uint32_t QINV = 199935; 

uint16_t montgomery_reduce (uint32_t a);
uint16_t barrett_reduce (uint16_t a);
uint16_t modular_reduction (uint32_t c);
uint16_t freeze (uint16_t x);

#endif
