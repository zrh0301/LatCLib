/* Carry-less Karatsuba kernel extracted from Mito-1-128, ngcc-harness
 * 5ce68dffcdac9b5701d28c08fdba81e13341ab64. The public ring size,
 * workspace accounting, input-tail handling and alias contract are generalized.
 * Original source provenance is retained with the Mito module. */
#include "poly/gf2x.h"
#include <string.h>
#define KARATSUBA_THRESHOLD 16

static void schoolbook_mul(uint64_t *r, const uint64_t *a, const uint64_t *b, size_t n) {
    memset(r, 0, 2 * n * sizeof(uint64_t));
    for (size_t i = 0; i < n; i++) {
        uint64_t ai = a[i];
        for (int bit = 0; bit < 64; bit++) {
            uint64_t mask = -((ai >> bit) & 1ULL);
            size_t base = i;
            int sh = bit;
            int inv = 64 - sh;
            if (sh == 0) {
                for (size_t j = 0; j < n; j++) {
                    r[base + j] ^= b[j] & mask;
                }
            } else {
                for (size_t j = 0; j < n; j++) {
                    r[base + j] ^= (b[j] << sh) & mask;
                    r[base + j + 1] ^= (b[j] >> inv) & mask;
                }
            }
        }
    }
}

/**
 * @brief Karatsuba multiplication using a caller-supplied temporary buffer.
 *
 * If n <= KARATSUBA_THRESHOLD, falls back to schoolbook_mul.
 * Otherwise splits operands in half and applies recursion.
 *
 * @param[out] r            Result buffer, size 2*n words.
 * @param[in]  a            Operand a, size n words.
 * @param[in]  b            Operand b, size n words.
 * @param[in]  n            Number of 64-bit words in a and b.
 * @param[in]  tmp_buffer  Temporary buffer, size >= 8*n words (child calls use remainder).
 */
static void karatsuba_mul(uint64_t *r, const uint64_t *a, const uint64_t *b, size_t n, uint64_t *tmp_buffer) {
    if (n <= KARATSUBA_THRESHOLD) {
        /* Common leaves of balanced recursion: keep constant trip counts so
         * extracting the kernel across translation units does not lose the
         * compiler specialization available in fixed-size callers. */
        if (n == 16) schoolbook_mul(r, a, b, 16);
        else if (n == 15) schoolbook_mul(r, a, b, 15);
        else schoolbook_mul(r, a, b, n);
        return;
    }

    size_t m = n >> 1;
    size_t n0 = m;
    size_t n1 = n - m;

    /* take successive chunks of tmp_buffer for each intermediate result */
    uint64_t *z0 = tmp_buffer;   /* low-half product, size 2*n words */
    uint64_t *z2 = z0 + 2 * n;   /* high-half product, size 2*n words */
    uint64_t *zmid = z2 + 2 * n; /* middle product, size 2*n words */

    /* ta and tb hold the sums of low and high halves: */
    /* ta[i] = a0[i] XOR a1[i], tb[i] = b0[i] XOR b1[i] for i < n1 */
    uint64_t *ta = zmid + 2 * n;
    uint64_t *tb = ta + n;

    /* buffer for child recursions */
    uint64_t *child_buffer = tmp_buffer + 8 * n;

    /* 1) low * low */
    karatsuba_mul(z0, a, b, n0, child_buffer);

    /* 2) high * high */
    karatsuba_mul(z2, a + m, b + m, n1, child_buffer);

    /* 3) (a0+a1)*(b0+b1) */
    for (size_t i = 0; i < n1; i++) {
        uint64_t loa = (i < n0 ? a[i] : 0);
        uint64_t lob = (i < n0 ? b[i] : 0);
        ta[i] = loa ^ a[m + i];
        tb[i] = lob ^ b[m + i];
    }
    karatsuba_mul(zmid, ta, tb, n1, child_buffer);

    /* 4) assemble into r */
    memset(r, 0, 2 * n * sizeof(uint64_t));
    for (size_t i = 0; i < 2 * n0; i++) r[i] ^= z0[i];
    for (size_t i = 0; i < 2 * n1; i++) r[2 * m + i] ^= z2[i];
    for (size_t i = 0; i < 2 * n1; i++) {
        uint64_t z0i = (i < 2 * n0 ? z0[i] : 0);
        uint64_t z2i = (i < 2 * n1 ? z2[i] : 0);
        uint64_t mid = zmid[i] ^ z0i ^ z2i;
        r[m + i] ^= mid;
    }
}


size_t pqc_gf2x_cyclic_workspace_words(size_t nbits)
{
    if (nbits == 0) return 0;
    const size_t n = nbits / 64 + (nbits % 64 != 0);
    const size_t max_words = SIZE_MAX / sizeof(uint64_t);
    /* Two normalized inputs and one double-width product. */
    if (n > max_words / 4) return 0;
    size_t words = 4 * n;
    /* Each recursion level owns 8*m words; sequential children share their
     * scratch. ceil(m/2) is the larger child even for odd lengths. */
    for (size_t m = n; m > KARATSUBA_THRESHOLD; m = m / 2 + m % 2) {
        if (m > (max_words - words) / 8) return 0;
        words += 8 * m;
    }
    return words;
}

int pqc_gf2x_mul_cyclic(uint64_t *out, const uint64_t *a, const uint64_t *b,
                       size_t nbits, uint64_t *workspace, size_t workspace_words)
{
    const size_t needed = pqc_gf2x_cyclic_workspace_words(nbits);
    if (needed == 0 || out == NULL || a == NULL || b == NULL ||
        workspace == NULL || workspace_words < needed) return -1;
    const size_t n = nbits / 64 + (nbits % 64 != 0);
    const unsigned shift = (unsigned)(nbits % 64);
    uint64_t *left = workspace, *right = left + n, *product = right + n;
    uint64_t *scratch = product + 2 * n;
    memcpy(left, a, n * sizeof(*a));
    memcpy(right, b, n * sizeof(*b));
    const uint64_t mask = shift ? (UINT64_C(1) << shift) - 1 : UINT64_MAX;
    left[n-1] &= mask;
    right[n-1] &= mask;
    karatsuba_mul(product, left, right, n, scratch);
    /* Inputs have degree < nbits, so one high-half fold is sufficient. */
    const size_t offset = nbits / 64;
    for (size_t i = 0; i < n; ++i) {
        uint64_t high = product[i + offset];
        if (shift) high = (high >> shift) | (product[i + offset + 1] << (64 - shift));
        out[i] = product[i] ^ high;
    }
    out[n-1] &= mask;
    return 0;
}

void pqc_gf2x_mul64(uint64_t out[2], uint64_t a, uint64_t b) {
    uint64_t low = 0, high = 0;
    for (unsigned bit = 0; bit < 64; ++bit) {
        const uint64_t mask = UINT64_C(0) - ((b >> bit) & 1);
        low ^= (a << bit) & mask;
        if (bit != 0) high ^= (a >> (64 - bit)) & mask;
    }
    out[0] = low; out[1] = high;
}
