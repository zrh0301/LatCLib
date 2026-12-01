#include "namespace.h"
/*
Copyright (c) 2026 Ying Liu.
Organization: State Key Laboratory of Cyberspace Security Defense,Institute of Information Engineering, CAS
              School of Cyber Security, University of Chinese Academy of Sciences  
File Description: Declares FFT-based spectral helper routines for the optimized POLARLAC-512 instance.
*/

#ifndef FFT_H
#define FFT_H

#include <stdint.h>
#include "params.h"

/**
 * @file fft.h
 * @brief FFT helper types and API used by the reference
 *        RL-KEM implementation.
 *
 * Notes:
 * - This header provides a 32-bit complex workspace for ternary input and
 *   function prototypes. Implementation tables live in fft.c.
 */

/**
 * @brief 32-bit complex integer workspace (real, imag)
 */
typedef struct { int32_t re, im; } ci32_t;

/**
 * @brief Check whether every squared spectral component stays below `bound`.
 * @param[in] a Exactly 1024 coefficients, each in {-1,0,1}.
 * @param[in] bound Positive bound, at most INT32_MAX (the caller uses 4096).
 * The input element type is int16_t; it does not permit arbitrary int16 input.
 * Workspace components are bounded by 712861 in absolute value, including
 * every rounding operation. Complex products fit int32_t; the final squared
 * norm uses int64_t after rounding each component by 256. The original
 * eight-bit twiddle and integer rounding semantics are retained: this is
 * not an exact real-number spectral norm predicate at the threshold.
 * @return 1 if every rounded squared component is < bound, otherwise 0.
 */
int fft_within_bound_int16(const int16_t *a, int32_t bound);


/**
 * @brief Compute the unique half-spectrum of a real int16 input polynomial.
 * @param[in] a Ternary coefficients {-1,0,1}, read at the provided stride.
 * @pre n is 1024 and stride is positive; the caller supplies all 1024 samples.
 * The output has scale 256 and uses 32-bit representatives, never int16_t.
 * @param[in] stride Distance between consecutive input samples.
 * @param[in] n Requested transform length; current implementations use
 *        `RL_KEM_N` and keep this parameter for compatibility.
 * @param[out] out Output array of length `RL_KEM_N_Half`.
 */
void real_fft_unique_raw_i16(const int16_t *a, int stride, int n, ci32_t *out);

#endif // FFT_H
