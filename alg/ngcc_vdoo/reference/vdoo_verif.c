#include "ngcc/auxfunc.h"
#include "vdoo_verif.h"
#include "util/ct.h"

void vdoo_optimized_evaluation(unsigned char *y, const unsigned char *pk, const unsigned char *x)
{
    uint8_t scratch[VDOO_Q * VDOO_M_BYTE];
    gf_composite_batch_quad(y, pk, x, VDOO_N, VDOO_M_BYTE, scratch, VDOO_FIELD);
}


int vdoo_verify(const uint8_t *digest, const uint8_t *signature, const pk_t *pk)
{
    unsigned char computed[VDOO_M_BYTE];
    unsigned char correct[VDOO_M_BYTE];
    unsigned char digest_salt[HASH_LEN + SALT_BYTES];

    if (digest == NULL || signature == NULL || pk == NULL)
        return -1;

#if VDOO_Q == 16 && (VDOO_N & 1)
    /* sign-33-8: the final packed byte contains only one field element.
     * Reject the unused nibble so an honest signature has one encoding. */
    if ((signature[VDOO_N_BYTE - 1] & 0xf0u) != 0)
        return -1;
#endif

    const uint8_t *salt = signature + VDOO_N_BYTE;
    memcpy(digest_salt, digest, HASH_LEN);
    memcpy(digest_salt + HASH_LEN, salt, SALT_BYTES);

    if (pseudoXOF(VDOO_M_BYTE * 8, digest_salt, sizeof(digest_salt) * 8, correct) != 0)
        return -1;

    vdoo_optimized_evaluation(computed, pk->pk, signature);

    return pqc_ct_equal(computed, correct, VDOO_M_BYTE) ? 0 : -1;
}
