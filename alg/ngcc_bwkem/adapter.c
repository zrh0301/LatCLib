/* BW-KEM C128, NGCC kem-08. Upstream ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043, Reference_Implementation/BW_KEM_C128.
 * Shared NTT, polynomial arithmetic, SM3/XOF, RNG and ct selection are reused.
 * The C128 sign branch and explicit-rejection wrapper are repaired; this is
 * not a complete side-channel assessment or proof of security. */
#include "internal.h"
#include "ngcc/bw128.h"
#include "ngcc/drng.h"
#include "util/secure_clear.h"
#include <string.h>
static int local_coins(uint8_t *coins, size_t n, pqc_rng_func rng, void *ctx)
{
  if (rng != NULL) return pqc_randombytes(coins, n, rng, ctx);
  uint8_t seed[32];
  DRNG_ctx drng;
  int rc = -1;
  if (pqc_randombytes(seed, sizeof(seed), NULL, NULL) == 0 &&
      init_random_number(&drng, seed, sizeof(seed)) == 0)
    rc = get_random_number(&drng, coins, (unsigned long long)n * 8);
  pqc_secure_clear(seed, sizeof(seed));
  pqc_secure_clear(&drng, sizeof(drng));
  return rc;
}
int pqc_bwkem_keypair_with_rng(uint8_t *pk, size_t pklen, uint8_t *sk, size_t sklen,
                              pqc_rng_func rng, void *ctx)
{
  if (pk == NULL || sk == NULL || pklen != PQC_BWKEM_PK_BYTES ||
      sklen != PQC_BWKEM_SK_BYTES) return -1;
  uint8_t coins[32];
  int rc = local_coins(coins, sizeof(coins), rng, ctx);
  if (rc == 0) rc = pqc_bwkem_keypair_derand(pk, sk, coins);
  pqc_secure_clear(coins, sizeof(coins));
  if (rc != 0) { memset(pk, 0, pklen); pqc_secure_clear(sk, sklen); }
  return rc;
}
int pqc_bwkem_encaps_with_rng(uint8_t *ct, size_t ctlen, uint8_t *ss, size_t sslen,
                             const uint8_t *pk, size_t pklen, pqc_rng_func rng, void *ctx)
{
  if (pk == NULL || ct == NULL || ss == NULL || pklen != PQC_BWKEM_PK_BYTES ||
      ctlen != PQC_BWKEM_CT_BYTES || sslen != PQC_BWKEM_SS_BYTES) return -1;
  uint8_t coins[16];
  int rc = local_coins(coins, sizeof(coins), rng, ctx);
  if (rc == 0) rc = pqc_bwkem_enc_derand(ct, ss, pk, coins);
  pqc_secure_clear(coins, sizeof(coins));
  if (rc != 0) { memset(ct, 0, ctlen); pqc_secure_clear(ss, sslen); }
  return rc;
}
int pqc_bwkem_decaps_checked(uint8_t *ss, size_t sslen, const uint8_t *ct, size_t ctlen,
                            const uint8_t *sk, size_t sklen)
{
  if (ss == NULL || ct == NULL || sk == NULL || sslen != PQC_BWKEM_SS_BYTES ||
      ctlen != PQC_BWKEM_CT_BYTES || sklen != PQC_BWKEM_SK_BYTES) return -1;
  int rc = pqc_bwkem_dec(ss, ct, sk);
  if (rc != 0) pqc_secure_clear(ss, sslen);
  return rc;
}
static int keypair(uint8_t *pk, uint8_t *sk)
{ return pqc_bwkem_keypair_with_rng(pk,784,sk,1585,NULL,NULL); }
static int encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{ return pqc_bwkem_encaps_with_rng(ct,768,ss,16,pk,784,NULL,NULL); }
static int decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{ return pqc_bwkem_decaps_checked(ss,16,ct,768,sk,1585); }
const pqc_kem *pqc_ngcc_bwkem_algorithm(void)
{
  static const pqc_kem algorithm = {"BW-KEM-C128",784,1585,768,16,keypair,encaps,decaps};
  return &algorithm;
}
