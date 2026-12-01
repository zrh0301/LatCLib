#include "gf/fp127.h"

/* Fold the Mersenne modulus. x <= 256 * 126^2; after three folds x <= 128. */
static uint8_t reduce(uint32_t x)
{
    x = (x & 127) + (x >> 7);
    x = (x & 127) + (x >> 7);
    x = (x & 127) + (x >> 7);
    uint32_t r = x - 127;
    return (uint8_t)(r + ((0u - (r >> 31)) & 127));
}
uint8_t pqc_fp127_add(uint8_t a, uint8_t b) { return reduce((uint32_t)a + b); }
uint8_t pqc_fp127_sub(uint8_t a, uint8_t b) { return reduce((uint32_t)a + 127 - b); }
uint8_t pqc_fp127_mul(uint8_t a, uint8_t b) { return reduce((uint32_t)a * b); }
uint8_t pqc_fp127_neg(uint8_t a) { return reduce(127u - a); }

uint8_t pqc_fp127_inner(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t total = 0;
    while (n) {
        size_t k = n < 256 ? n : 256;
        uint32_t sum = 0;
        for (size_t i = 0; i < k; ++i) sum += (uint32_t)a[i] * b[i];
        total = pqc_fp127_add(total, reduce(sum));
        a += k; b += k; n -= k;
    }
    return total;
}
void pqc_fp127_matvec(uint8_t *out, const uint8_t *matrix,
                      const uint8_t *v, size_t rows, size_t cols)
{
    if (cols == 0) {
        for (size_t i = 0; i < rows; ++i) out[i] = 0;
        return;
    }
    for (size_t i = 0; i < rows; ++i)
        out[i] = pqc_fp127_inner(matrix + i * cols, v, cols);
}
