/* NTRE-128 reference, NGCC kem-27; ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043. Adapted for shared LatCLib kernels. */
#include <string.h>
#include "symmetric.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"

#define BITS(n) ((unsigned long long)(n) * 8)

int hash_G(uint8_t out[NTRE_GBYTES],
            const uint8_t pk[NTRE_PUBLICKEYBYTES])
{
    return sm3hash(256, pk, BITS(NTRE_PUBLICKEYBYTES), out);
}

int hash_H(uint8_t out[HASH_H_OUTBYTES],
            const uint8_t r[NTRE_RBYTES],
            const uint8_t h_pk[NTRE_GBYTES])
{
    uint8_t data[1 + NTRE_RBYTES + NTRE_GBYTES];

    data[0] = 0x02;
    memcpy(data + 1,                r,    NTRE_RBYTES);
    memcpy(data + 1 + NTRE_RBYTES,  h_pk, NTRE_GBYTES);
    int rc = pseudoXOF(BITS(HASH_H_OUTBYTES), data, BITS(sizeof data), out);
    pqc_secure_clear(data, sizeof(data));
    return rc;
}

int hash_F(uint8_t out[NTRE_RBYTES],
            const uint8_t m1[NTRE_M1BYTES])
{
    uint8_t data[1 + NTRE_M1BYTES];

    data[0] = 0x01;
    memcpy(data + 1, m1, NTRE_M1BYTES);
    int rc = pseudoXOF(BITS(NTRE_RBYTES), data, BITS(sizeof data), out);
    pqc_secure_clear(data, sizeof(data));
    return rc;
}

int sample_psi1(uint8_t buf[NTRE_SAMPLEBYTES],
                 const uint8_t seed[NTRE_SYMBYTES])
{
    uint8_t data[1 + NTRE_SYMBYTES];

    data[0] = 0x00;
    memcpy(data + 1, seed, NTRE_SYMBYTES);
    int rc = pseudoXOF(BITS(NTRE_SAMPLEBYTES), data, BITS(sizeof data), buf);
    pqc_secure_clear(data, sizeof(data));
    return rc;
}
