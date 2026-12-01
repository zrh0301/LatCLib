/* BW-KEM C128 FO transform, preserving the submitted SM3 byte format.
 * Malformed fixed-size ciphertexts receive the specified implicit-rejection
 * key and success. Random/hash faults remain errors. */
#include <string.h>
#include "kem.h"
#include "indcpa.h"
#include "symmetric.h"
#include "util/ct.h"
#include "util/secure_clear.h"
int crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins)
{
  if (indcpa_keypair_derand(pk, sk, coins) != 0) return -1;
  memcpy(sk + KYBER_INDCPA_SECRETKEYBYTES, pk, KYBER_PUBLICKEYBYTES);
  memcpy(sk + KYBER_SECRETKEYBYTES - PREFIXHASHBYTES - KYBER_SYMBYTES,
         pk, PREFIXHASHBYTES);
  memcpy(sk + KYBER_SECRETKEYBYTES - KYBER_SYMBYTES,
         coins + KYBER_SYMBYTES, KYBER_SYMBYTES);
  return 0;
}
int crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss,
                          const uint8_t *pk, const uint8_t *coins)
{
  int rc = -1;
  uint8_t buf[KYBER_INDCPA_MSGBYTES + PREFIXHASHBYTES];
  uint8_t kr[2 * KYBER_SYMBYTES];
  memcpy(buf, coins, KYBER_INDCPA_MSGBYTES);
  memcpy(buf + KYBER_INDCPA_MSGBYTES, pk, PREFIXHASHBYTES);
  if (hash_g(kr, buf, sizeof(buf)) != 0 ||
      indcpa_enc(ct, buf, pk, kr + KYBER_SYMBYTES) != 0) goto cleanup;
  memcpy(ss, kr, KYBER_SSBYTES);
  rc = 0;
cleanup:
  pqc_secure_clear(buf, sizeof(buf));
  pqc_secure_clear(kr, sizeof(kr));
  return rc;
}
int crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
  int rc = -1;
  uint8_t buf[KYBER_INDCPA_MSGBYTES + PREFIXHASHBYTES];
  uint8_t kr[2 * KYBER_SYMBYTES], reject[KYBER_SSBYTES];
  uint8_t cmp[KYBER_CIPHERTEXTBYTES];
  const uint8_t *pk = sk + KYBER_INDCPA_SECRETKEYBYTES;
  indcpa_dec(buf, ct, sk);
  memcpy(buf + KYBER_INDCPA_MSGBYTES,
         sk + KYBER_SECRETKEYBYTES - PREFIXHASHBYTES - KYBER_SYMBYTES,
         PREFIXHASHBYTES);
  if (hash_g(kr, buf, sizeof(buf)) != 0 ||
      indcpa_enc(cmp, buf, pk, kr + KYBER_SYMBYTES) != 0 ||
      rkprf(reject, sk + KYBER_SECRETKEYBYTES - KYBER_SYMBYTES, ct) != 0)
    goto cleanup;
  pqc_ct_select(reject, kr, KYBER_SSBYTES,
                (uint8_t)pqc_ct_equal(ct, cmp, sizeof(cmp)));
  memcpy(ss, reject, KYBER_SSBYTES);
  rc = 0;
cleanup:
  pqc_secure_clear(buf, sizeof(buf));
  pqc_secure_clear(kr, sizeof(kr));
  pqc_secure_clear(reject, sizeof(reject));
  return rc;
}
