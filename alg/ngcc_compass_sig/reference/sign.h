#ifndef SIGN_H
#define SIGN_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "operation.h"
#include "polyvec.h"
#include "poly.h"

#define crypto_sign_keypair COMPASS_SIG_NAMESPACE(keypair)
int crypto_sign_keypair(uint8_t *pk, uint8_t *sk, cs_operation *op);

#define crypto_sign_signature_internal COMPASS_SIG_NAMESPACE(signature_internal)
int crypto_sign_signature_internal(uint8_t *sig,
                                   size_t *siglen,
                                   const uint8_t *m,
                                   size_t mlen,
                                   const uint8_t *pre,
                                   size_t prelen,
                                   const uint8_t rnd[RNDBYTES],
                                   const uint8_t *sk, cs_operation *op);

#define crypto_sign_signature COMPASS_SIG_NAMESPACE(signature)
int crypto_sign_signature(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen,
                          const uint8_t *ctx, size_t ctxlen,
                          const uint8_t *sk, cs_operation *op);


#define crypto_sign_verify_internal COMPASS_SIG_NAMESPACE(verify_internal)
int crypto_sign_verify_internal(const uint8_t *sig,
                                size_t siglen,
                                const uint8_t *m,
                                size_t mlen,
                                const uint8_t *pre,
                                size_t prelen,
                                const uint8_t *pk, cs_operation *op);

#define crypto_sign_verify COMPASS_SIG_NAMESPACE(verify)
int crypto_sign_verify(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen,
                       const uint8_t *pk, cs_operation *op);


#endif
