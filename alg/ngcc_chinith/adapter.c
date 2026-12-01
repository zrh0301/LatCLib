/* Chinith author revision 0.0.2, sm4th_d3_128f_tight (non-EM OWF).
 * Retains the revised protocol domain, a0 challenge binding and ICCS hash
 * mapping; shared primitives and operation-local errors preserve its KAT.
 * No package-wide permissive license is inferred from individual files. */
#include "internal.h"
#include "reference/sm4th_d3_128f_tight.h"
#include "core/pqc_signature.h"
#include "ngcc/rng.h"
#include "util/secure_clear.h"
#include <string.h>

#define CHINITH_MSG_MAX (UINT64_C(1) << 60)

int pqc_ngcc_chinith_keypair_rng(uint8_t *pk, size_t plen, uint8_t *sk, size_t slen,
                                pqc_rng_func rng, void *ctx) {
    pqc_ngcc_rng random = {0};
    uint8_t key[16] = {0}, input[16] = {0};
    int rc = -1;
    if (!pk || !sk || plen != CHINITH_PK_BYTES || slen != CHINITH_SK_BYTES) return -1;
    if (pqc_ngcc_rng_init(&random, rng, ctx)) goto cleanup;
    /* An injected callback may never leave the excluded key subset. Bound
     * retries; the independent sampling failure probability is 2^-256. */
    for (unsigned attempt = 0; attempt < 128; ++attempt) {
        if (pqc_ngcc_rng_bytes(&random, key, sizeof(key))) goto cleanup;
        if ((key[0] & 3) == 3) continue;
        if (pqc_ngcc_rng_bytes(&random, input, sizeof(input))) goto cleanup;
        rc = sm4th_d3_128f_tight_keygen(pk, sk, key, input);
        break;
    }
cleanup:
    pqc_ngcc_rng_clear(&random);
    pqc_secure_clear(key, sizeof(key)); pqc_secure_clear(input, sizeof(input));
    if (rc) { pqc_secure_clear(pk, plen); pqc_secure_clear(sk, slen); }
    return rc ? -1 : 0;
}

int pqc_ngcc_chinith_signature_rng(uint8_t *sig, size_t cap, size_t *slen,
                                  const uint8_t *m, size_t n, const uint8_t *sk,
                                  size_t sklen, pqc_rng_func rng, void *ctx) {
    pqc_ngcc_rng random = {0};
    uint8_t rho[SIGN_RANDOMNESS_BYTES] = {0};
    int rc = -1;
    if (!sig || !slen || !sk || (!m && n) || n > CHINITH_MSG_MAX ||
        cap < CHINITH_SIG_BYTES || sklen != CHINITH_SK_BYTES) return -1;
    *slen = 0;
    if (pqc_ngcc_rng_init(&random, rng, ctx) ||
        pqc_ngcc_rng_bytes(&random, rho, sizeof(rho))) goto cleanup;
    *slen = CHINITH_SIG_BYTES;
    rc = sm4th_d3_128f_tight_sign_with_randomness(sk, m, n, rho, sizeof(rho), sig, slen);
cleanup:
    pqc_ngcc_rng_clear(&random); pqc_secure_clear(rho, sizeof(rho));
    if (rc) { pqc_secure_clear(sig, CHINITH_SIG_BYTES); *slen = 0; }
    return rc ? -1 : 0;
}

int pqc_ngcc_chinith_verify(const uint8_t *sig, size_t slen, const uint8_t *m,
                           size_t n, const uint8_t *pk, size_t plen) {
    if (!sig || !pk || (!m && n) || n > CHINITH_MSG_MAX ||
        slen != CHINITH_SIG_BYTES || plen != CHINITH_PK_BYTES) return -1;
    return sm4th_d3_128f_tight_verify(pk, m, n, sig, slen) ? -1 : 0;
}

static int keypair(uint8_t *pk, uint8_t *sk) {
    return pqc_ngcc_chinith_keypair_rng(pk, CHINITH_PK_BYTES, sk, CHINITH_SK_BYTES, NULL, NULL);
}
static int sign_message(uint8_t *sm, size_t *smlen, const uint8_t *m, size_t n,
                        const uint8_t *sk) {
    size_t siglen = 0;
    if (!sm || !smlen || n > SIZE_MAX - CHINITH_SIG_BYTES) return -1;
    if (pqc_ngcc_chinith_signature_rng(sm, CHINITH_SIG_BYTES, &siglen, m, n, sk,
                                      CHINITH_SK_BYTES, NULL, NULL)) { *smlen = 0; return -1; }
    if (n) memcpy(sm + siglen, m, n);
    *smlen = siglen + n; return 0;
}
static int open_message(uint8_t *m, size_t *n, const uint8_t *sm, size_t slen,
                        const uint8_t *pk) {
    if (!m || !n || !sm || slen < CHINITH_SIG_BYTES) return -1;
    const size_t len = slen - CHINITH_SIG_BYTES;
    if (pqc_ngcc_chinith_verify(sm, CHINITH_SIG_BYTES, sm + CHINITH_SIG_BYTES, len,
                               pk, CHINITH_PK_BYTES)) { *n = 0; return -1; }
    if (len) memcpy(m, sm + CHINITH_SIG_BYTES, len);
    *n = len; return 0;
}
const pqc_signature *pqc_ngcc_chinith_algorithm(void) {
    static const pqc_signature algorithm = {
        "Chinith-SM4th-d3-128f-tight-v0.0.2", CHINITH_PK_BYTES, CHINITH_SK_BYTES,
        CHINITH_SIG_BYTES, keypair, sign_message, open_message
    };
    return &algorithm;
}
