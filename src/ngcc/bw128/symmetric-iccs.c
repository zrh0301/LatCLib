/* NGCC C128 SM3 instantiation. Every helper propagates allocation/hash errors. */
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include "symmetric.h"

static int xof(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
  if (outlen > ULLONG_MAX / 8 || inlen > ULLONG_MAX / 8) return -1;
  return pseudoXOF((unsigned long long)outlen * 8, in,
                   (unsigned long long)inlen * 8, out) == 0 ? 0 : -1;
}
int kyber_iccs_hash_h(uint8_t out[32], const uint8_t *in, size_t inlen)
{
  if (inlen > ULLONG_MAX / 8) return -1;
  return sm3hash(256, in, (unsigned long long)inlen * 8, out) == 0 ? 0 : -1;
}
int kyber_iccs_hash_g(uint8_t out[32], const uint8_t *in, size_t inlen)
{ return kyber_iccs_hash_h(out, in, inlen); }
void kyber_iccs_xof_absorb(xof_state *state, const uint8_t seed[KYBER_SYMBYTES],
                           uint8_t x, uint8_t y)
{
  memcpy(state->extseed, seed, KYBER_SYMBYTES);
  state->extseed[KYBER_SYMBYTES] = x;
  state->extseed[KYBER_SYMBYTES + 1] = y;
  state->squeezed_bytes = 0;
}
int kyber_iccs_xof_squeezeblocks(uint8_t *out, size_t blocks, xof_state *state)
{
  if (blocks == 0) return 0;
  if (blocks > (SIZE_MAX - state->squeezed_bytes) / XOF_BLOCKBYTES) return -1;
  size_t chunk = blocks * XOF_BLOCKBYTES;
  size_t total = state->squeezed_bytes + chunk;
  /* Initial matrix squeeze fits here; rare retries use checked allocation. */
  uint8_t first[3 * XOF_BLOCKBYTES];
  uint8_t *stream = total <= sizeof(first) ? first : malloc(total);
  if (stream == NULL) return -1;
  int rc = xof(stream, total, state->extseed, sizeof(state->extseed));
  if (rc == 0) {
    memcpy(out, stream + state->squeezed_bytes, chunk);
    state->squeezed_bytes = total;
  }
  if (stream != first) free(stream);
  return rc;
}
int kyber_iccs_prf(uint8_t *out, size_t outlen,
                    const uint8_t key[KYBER_SYMBYTES], uint8_t nonce)
{
  uint8_t extkey[KYBER_SYMBYTES + 1];
  memcpy(extkey, key, KYBER_SYMBYTES);
  extkey[KYBER_SYMBYTES] = nonce;
  int rc = xof(out, outlen, extkey, sizeof(extkey));
  pqc_secure_clear(extkey, sizeof(extkey));
  return rc;
}
int kyber_iccs_rkprf(uint8_t out[KYBER_SSBYTES],
                      const uint8_t key[KYBER_SYMBYTES],
                      const uint8_t ct[KYBER_CIPHERTEXTBYTES])
{
  uint8_t input[KYBER_SYMBYTES + KYBER_CIPHERTEXTBYTES];
  memcpy(input, key, KYBER_SYMBYTES);
  memcpy(input + KYBER_SYMBYTES, ct, KYBER_CIPHERTEXTBYTES);
  int rc = xof(out, KYBER_SSBYTES, input, sizeof(input));
  pqc_secure_clear(input, sizeof(input));
  return rc;
}
