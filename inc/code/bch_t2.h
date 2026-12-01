#ifndef PQC_BCH_T2_H
#define PQC_BCH_T2_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Binary primitive narrow-sense BCH, t=2, with polynomial-basis GF(2^m).
 * m=5: field x^5+x^2+1, full length31, generator0x769, parity10 bits.
 * m=7: field x^7+x^3+1, full length127, generator0x4377, parity14 bits.
 * Byte-aligned shortened messages:1..2 bytes for m5 or1..14 for m7.
 * MSB-first systematic codeword: data bytes then two parity bytes, with
 * low(16-2m) parity-padding bits zero. Actual code length is8*bytes+2m;
 * it is neither the full length nor the codeword buffer length in bits.
 * Encode writes two parity bytes. Exact parity==data+bytes is allowed.
 * Decode reads bytes+2 and writes bytes message bytes. Exact out==codeword
 * allowed; other partial overlap unsupported. Padding bits are ignored.
 * Return-1 for invalid pointers/parameters, leaving outputs unchanged.
 * Decode returns0 after at most2 bit corrections;1 if no such codeword was
 * found, with the original message copied to output. Beyond-radius errors
 * can miscorrect, as for other bounded-distance decoders. Valid calls use
 * public-size loops, no syndrome-indexed tables or error-position writes. */
int pqc_bch_t2_encode(uint8_t parity[2],const uint8_t *data,size_t bytes,unsigned m);
int pqc_bch_t2_decode(uint8_t *out,const uint8_t *codeword,size_t bytes,unsigned m);
#ifdef __cplusplus
}
#endif
#endif
