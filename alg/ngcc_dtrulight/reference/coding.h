/* DTRU-Light, NGCC kem-14; derived from the submitted reference implementation
 * at ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * ICCS supplies submission software without a warranty of uninterrupted/error-free
 * operation and takes no responsibility for use for other purposes. No separate
 * permissive candidate license was present in the archived source tree.
 * Adapted to shared LatCLib field, polynomial, packing and RNG/hash operators. */
#include "../namespace.h"
#ifndef PQC_DTRULIGHT_CODING_H
#define PQC_DTRULIGHT_CODING_H

#include <stdint.h>
#include "params.h"

uint8_t encode_e8(uint8_t m);
uint8_t decode_e8(int16_t vec[16]);

#endif