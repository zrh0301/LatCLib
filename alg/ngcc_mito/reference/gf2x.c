/* Mito-specific module-matrix layout; polynomial multiplication is shared. */
#include "gf2x.h"
#include "vector.h"
#include "poly/gf2x.h"
#include "util/secure_clear.h"

int vect_mul_1(uint64_t *o, const uint64_t *a1, const uint64_t *a2)
{
    /* Fixed Mito-1-128: query requires 4596 words; retain automatic storage.
     * No per-product allocation or protocol dependency enters the shared core. */
    _Static_assert(PARAM_N == 15373 && VEC_N_SIZE_64 == 241, "Mito-1-128 only");
    uint64_t workspace[20 * VEC_N_SIZE_64];
    int rc = pqc_gf2x_mul_cyclic(o, a1, a2, PARAM_N, workspace,
                                 sizeof(workspace) / sizeof(workspace[0]));
    pqc_secure_clear(workspace, sizeof(workspace));
    return rc;
}

//compute z = ((h1, h2), (h2, h1))*(y1, y2)
int vect_mul_2(uint64_t z[2][VEC_N_SIZE_64], const uint64_t h[2][VEC_N_SIZE_64], const uint64_t y[2][VEC_N_SIZE_64]) {
    uint64_t u[2][VEC_N_SIZE_64] = { 0 };
    uint64_t v[2][VEC_N_SIZE_64] = { 0 };

    if (vect_mul_1(z[0], y[0], h[0]) != 0) return -1;
    if (vect_mul_1(v[0], y[1], h[1]) != 0) return -1;
    vect_add(u[0], y[0], y[1], VEC_N_SIZE_64);
    vect_add(u[1], h[0], h[1], VEC_N_SIZE_64);
    if (vect_mul_1(v[1], u[0], u[1]) != 0) return -1;
    vect_add(z[0], z[0], v[0], VEC_N_SIZE_64);
    vect_add(z[1], z[0], v[1], VEC_N_SIZE_64);
    return 0;
}

//compute z = ((h1, h2, h3, h4), (h2, h1, h4, h3), (h3, h4, h1, h2), (h4, h3, h2, h1))*(y1, y2, y3, y4)
int vect_mul_4(uint64_t z[4][VEC_N_SIZE_64], const uint64_t h[4][VEC_N_SIZE_64], const uint64_t y[4][VEC_N_SIZE_64]) {
    int i;
    uint64_t u[4][VEC_N_SIZE_64] = { 0 };
    uint64_t v[4][VEC_N_SIZE_64] = { 0 };

    if (vect_mul_2(z, h, y) != 0) return -1;
    if (vect_mul_2(v, h + 2, y + 2) != 0) return -1;
    vect_add(u[0], h[0], h[2], VEC_N_SIZE_64);
    vect_add(u[1], h[1], h[3], VEC_N_SIZE_64);
    vect_add(u[2], y[0], y[2], VEC_N_SIZE_64);
    vect_add(u[3], y[1], y[3], VEC_N_SIZE_64);
    if (vect_mul_2(v + 2, u, u + 2) != 0) return -1;

    for (i = 0; i < 4; i++)
        vect_add(z[i], z[i & 1], v[i], VEC_N_SIZE_64);
    return 0;
}

/**
 * @brief Carry-less multiplication mod (X^PARAM_N - 1).
 *
 * Computes o = h * y, PARAM_L operands of VEC_N_SIZE_64 words, then reduces.
 *
 * @param[out] z   Result buffer, PARAM_L operands and size VEC_N_SIZE_64 words.
 * @param[in]  h  Operand vectors h(x).
 * @param[in]  y  Operand vectors y(x).
 */
int vect_mul(uint64_t z[PARAM_L][VEC_N_SIZE_64], const uint64_t h[PARAM_L][VEC_N_SIZE_64], const uint64_t y[PARAM_L][VEC_N_SIZE_64]) {
#if PARAM_L == 2
    if (vect_mul_2(z, h, y) != 0) return -1;
#elif PARAM_L == 4
    if (vect_mul_4(z, h, y) != 0) return -1;
#else
#error "PARAM_L must be in {2,4}"
#endif
    return 0;
}