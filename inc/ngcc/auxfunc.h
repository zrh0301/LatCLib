#ifndef PQC_NGCC_AUXFUNC_H
#define PQC_NGCC_AUXFUNC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ICCS NGCC placeholder hash primitives.
 *
 * These are the reference auxiliary functions that every NGCC submission is
 * required to use for correctness and preliminary performance evaluation.
 * They are built on SM3 (GB/T 32905-2016) and carry no security claim; later
 * NGCC rounds replace them with functions derived from the new hash track.
 *
 * All lengths are expressed in BITS, matching the ICCS interface. A NULL
 * message is accepted only for zero bits. Callers provide buffers large
 * enough for the declared lengths. The int-returning functions return zero
 * on success and a negative value on invalid input or allocation failure;
 * rejected input leaves output unchanged. Length arithmetic and size_t
 * representability are checked before accessing the message. */

/* SM3 over a representable bit string. This legacy void wrapper leaves the
 * output untouched on invalid input; use sm3hash when an error is needed. */
void pqc_ngcc_sm3_bit(const unsigned char *msg, unsigned long long msg_len_bits,
                      unsigned char *digest);

/* SM3 digest. digest_len_bits must be 256. */
int sm3hash(int digest_len_bits, const unsigned char *msg,
            unsigned long long msg_len_bits, unsigned char *digest);

/* SM3/HMAC-SM3 derived pseudo-hash. digest_len_bits is 512, 768 or 1024.
 * msg_len_bits plus the 528-bit internal prefix must fit unsigned long long,
 * and its rounded byte length must fit size_t. */
int pseudohash(int digest_len_bits, const unsigned char *msg,
               unsigned long long msg_len_bits, unsigned char *digest);

/* Counter-mode SM3 XOF (GB/T 32918.4-2016 5.4.3). output_len_bits must be
 * below 2^40 - 2^8. The message plus its 32-bit counter and the rounded output
 * allocation must be representable. Zero output bits succeeds without writing
 * output (which may be NULL). */
int pseudoXOF(unsigned long long output_len_bits, const unsigned char *msg,
              unsigned long long msg_len_bits, unsigned char *output);

#ifdef __cplusplus
}
#endif

#endif
