/* Phoenix-SHAKE-128f (reference signature generation).
 * Source: ngcc-dev/ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * The descriptor gives a verified allocation upper bound for variable-length
 * signatures, including the 2-byte TFORS length prefix. Shared SHAKE and RNG
 * operators replace the submission's duplicate implementations/global RNG.
 * This integration is not a security proof or a constant-time certification.
 */
#include "reference/api.h"
#include "core/pqc_signature.h"
#include <string.h>

static int keypair(uint8_t *pk, uint8_t *sk)
{
    return pqc_ngcc_phoenix_keypair_rng(pk, sk, NULL, NULL);
}

static int sign_message(uint8_t *sm, size_t *smlen, const uint8_t *m,
                        size_t mlen, const uint8_t *sk)
{
    size_t siglen;
    if (!sm || !smlen || !sk || (!m && mlen) || mlen > SIZE_MAX - SPX_BYTES)
        return -1;
    if (pqc_ngcc_phoenix_signature_rng(sm, &siglen, m, mlen, sk, NULL, NULL))
        return -1;
    if (mlen) memcpy(sm + siglen, m, mlen);
    *smlen = siglen + mlen;
    return 0;
}

static int open_message(uint8_t *m, size_t *mlen, const uint8_t *sm,
                        size_t smlen, const uint8_t *pk)
{
    size_t siglen, n;
    if (!m || !mlen || !pk ||
        pqc_ngcc_phoenix_signature_length(sm, smlen, &siglen)) return -1;
    n = smlen - siglen;
    if (pqc_ngcc_phoenix_verify(sm, siglen, sm + siglen, n, pk)) return -1;
    if (n) memcpy(m, sm + siglen, n);
    *mlen = n;
    return 0;
}

static const pqc_signature algorithm = {
    "Phoenix-SHAKE-128f", SPX_PK_BYTES, SPX_SK_BYTES, SPX_BYTES,
    keypair, sign_message, open_message
};

const pqc_signature *pqc_ngcc_phoenix_algorithm(void)
{
    return &algorithm;
}
