/* Octarine-128, ICCS NGCC sign-16.
 * Source: ngcc-dev/ngcc-harness, commit
 * 12facd9ffd2909f546b04cef427d425f5d615043, Octarine-128 reference family.
 * Domain separation and serialized bytes retain the submitted format.
 * sign-16-3/-4/-5: every hash/XOF failure is propagated; keys are staged.
 * Public operations use per-call RNG contexts seeded by the system RNG.
 * The design's proof gaps and unassessed timing behavior remain; successful
 * integration is not a security proof or a constant-time certification.
 */
#include "reference/sign.h"
#include "core/pqc_signature.h"
#include "util/rand.h"
#include "util/secure_clear.h"
#include <limits.h>
#include <string.h>

static int seed_rng(DRNG_ctx *rng)
{
    uint8_t seed[64];
    int status = pqc_randombytes(seed, sizeof(seed), NULL, NULL);
    if (status == 0)
        status = init_random_number(rng, seed, sizeof(seed));
    pqc_secure_clear(seed, sizeof(seed));
    return status;
}

static int keypair(uint8_t *pk, uint8_t *sk)
{
    DRNG_ctx rng;
    unsigned long long pk_len = 0, sk_len = 0;
    int status = -1;
    if (pk == NULL || sk == NULL)
        return -1;
    if (seed_rng(&rng) == 0)
        status = sig_keygen(pk, &pk_len, sk, &sk_len, &rng);
    pqc_secure_clear(&rng, sizeof(rng));
    return status;
}

static int sign_message(uint8_t *sm, size_t *smlen, const uint8_t *m,
                        size_t mlen, const uint8_t *sk)
{
    DRNG_ctx rng;
    unsigned long long siglen = 0;
    int status = -1;
    if (sm == NULL || smlen == NULL || sk == NULL ||
        (m == NULL && mlen != 0) || mlen > SIZE_MAX - RRLWR_SIGN_SIG_LEN ||
        mlen > ULLONG_MAX / 8 - 512)
        return -1;
    if (seed_rng(&rng) == 0)
        status = sig_sign((uint8_t *)sk, RRLWR_SIGN_SK_LEN,
                          (uint8_t *)m, mlen, sm, &siglen, &rng);
    pqc_secure_clear(&rng, sizeof(rng));
    if (status != 0)
        return status;
    if (mlen != 0)
        memcpy(sm + siglen, m, mlen);
    *smlen = (size_t)siglen + mlen;
    return 0;
}

static int open_message(uint8_t *m, size_t *mlen, const uint8_t *sm,
                        size_t smlen, const uint8_t *pk)
{
    if (m == NULL || mlen == NULL || sm == NULL || pk == NULL ||
        smlen < RRLWR_SIGN_SIG_LEN || smlen > ULLONG_MAX / 8 - 512)
        return -1;
    size_t n = smlen - RRLWR_SIGN_SIG_LEN;
    int status = sig_verify((uint8_t *)pk, RRLWR_SIGN_PK_LEN,
                            (uint8_t *)sm, RRLWR_SIGN_SIG_LEN,
                            (uint8_t *)sm + RRLWR_SIGN_SIG_LEN, n);
    if (status != 0)
        return status;
    if (n != 0)
        memcpy(m, sm + RRLWR_SIGN_SIG_LEN, n);
    *mlen = n;
    return 0;
}

static const pqc_signature algorithm = {
    "Octarine-128", RRLWR_SIGN_PK_LEN, RRLWR_SIGN_SK_LEN, RRLWR_SIGN_SIG_LEN,
    keypair, sign_message, open_message
};

const pqc_signature *pqc_ngcc_octarine_algorithm(void)
{
    return &algorithm;
}
