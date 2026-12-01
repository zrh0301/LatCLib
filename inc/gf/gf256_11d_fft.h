#ifndef PQC_GF256_11D_FFT_H
#define PQC_GF256_11D_FFT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Evaluate a GF(256)/0x11d polynomial of count coefficients, 1<=count<=16.
 * Coefficients use their low byte; coefficients beyond count are zero.
 * out[i] = f(bit_reverse8(i)), for 0<=i<256. The count input coefficients are
 * read before writing output, so exact out==in alias is supported when the
 * allocation has 256 elements. Other partial overlaps are unsupported.
 * Return 0 on success, -1 for NULL/invalid count, leaving output unchanged. */
int pqc_gf256_11d_fft16(uint16_t out[256],const uint16_t *in,size_t count);
/* XOR the HQC/QUBE error-location map into error[256]. Coordinates1..254
 * indicate roots at alpha^-j (alpha=2); coordinate0 XORs roots at 0 and1.
 * Coordinate255 remains untouched. eval uses the order above. Arrays must
 * not overlap. Return -1 for NULL with output unchanged, otherwise0. */
int pqc_gf256_11d_fft16_roots_xor(uint8_t error[256],const uint16_t eval[256]);
#ifdef __cplusplus
}
#endif
#endif
