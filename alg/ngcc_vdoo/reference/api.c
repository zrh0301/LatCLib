#include "ngcc/auxfunc.h"
#include "api.h"

#include "vdoo_keypair.h"
#include "vdoo_sign.h"
#include "vdoo_verif.h"
#include "vdoo_config.h"
#include <limits.h>


int crypto_sign_keypair(unsigned char *pk, unsigned char *sk) {
    unsigned char sk_seed[LEN_SKSEED] = { 0 };
    if (pk == NULL || sk == NULL ||
        get_random_number(&pqc_ngcc_vdoo_drng, sk_seed, LEN_SKSEED * 8ULL) != 0)
        return -1;

    int r = generate_keypair((pk_t*)pk, (sk_t*)sk, sk_seed);

    for(int i=0;i<LEN_SKSEED;i++)
        sk_seed[i]=0;
    return r;
}

int crypto_sign(unsigned char *sm, unsigned long long *smlen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk) {
    unsigned char digest[HASH_LEN] = {0};
    if (sm == NULL || smlen == NULL || sk == NULL ||
        (m == NULL && mlen != 0) || mlen > SIZE_MAX - CRYPTO_BYTES ||
        mlen > (ULLONG_MAX - 32ULL) / 8)
        return -1;
    if (pseudoXOF(HASH_LEN * 8, m != NULL ? m : (const unsigned char *)"",
                  mlen * 8, digest) != 0)
        return -1;

    int r = -1;
    r = vdoo_sign(sm + mlen, (const sk_t *)sk, digest);
    if (r != 0)
        return r;

    if (mlen != 0)
        memmove(sm, m, (size_t)mlen);
    smlen[0] = mlen + CRYPTO_BYTES;

    return r;
}

int crypto_sign_open(unsigned char *m, unsigned long long *mlen,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk) {
    if (sm == NULL || pk == NULL || mlen == NULL ||
        CRYPTO_BYTES > smlen || smlen > SIZE_MAX ||
        smlen - CRYPTO_BYTES > (ULLONG_MAX - 32ULL) / 8)
        return -1;

    unsigned long long msg_len = smlen - CRYPTO_BYTES;
    const uint8_t *signature = sm + msg_len;

    unsigned char digest[HASH_LEN] = {0};
    if (pseudoXOF(HASH_LEN * 8, sm, msg_len * 8, digest) != 0)
        return -1;

    int r = vdoo_verify(digest, signature, (const pk_t *)pk);

    if (r == 0)
    {
        if (m != NULL && msg_len != 0)
            memmove(m, sm, (size_t)msg_len);
        *mlen = msg_len;
    }

    return r;
}
