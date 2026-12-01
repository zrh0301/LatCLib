/* NTRE-128 reference, NGCC kem-27; ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043. Adapted for shared LatCLib kernels. */
#ifndef PQC_NTRE_SYMMETRIC_H
#define PQC_NTRE_SYMMETRIC_H

#include <stdint.h>
#define hash_G pqc_ntre_hash_G
#define hash_H pqc_ntre_hash_H
#define hash_F pqc_ntre_hash_F
#define sample_psi1 pqc_ntre_sample_psi1

#include "params.h"

#define HASH_H_OUTBYTES (NTRE_M1BYTES + NTRE_RHOBYTES + NTRE_SSBYTES)

int hash_G(uint8_t out[NTRE_GBYTES],
            const uint8_t pk[NTRE_PUBLICKEYBYTES]);

int hash_H(uint8_t out[HASH_H_OUTBYTES],
            const uint8_t r[NTRE_RBYTES],
            const uint8_t h_pk[NTRE_GBYTES]);

int hash_F(uint8_t out[NTRE_RBYTES],
            const uint8_t m1[NTRE_M1BYTES]);

int sample_psi1(uint8_t buf[NTRE_SAMPLEBYTES],
                 const uint8_t seed[NTRE_SYMBYTES]);

#endif /* PQC_NTRE_SYMMETRIC_H */
