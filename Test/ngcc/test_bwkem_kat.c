/* Full ICCS ten-record schedule; digest from pinned upstream kem-08/kat.sha256. */
#include "../../alg/ngcc_bwkem/internal.h"
#include "ngcc/drng.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
#include <stdio.h>
#include <string.h>

static int drng_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx, out, (unsigned long long)n * 8); }
static void hex(FILE *f, const char *name, const uint8_t *p, size_t n)
{
  fprintf(f, "%s = ", name);
  for (size_t i = 0; i < n; ++i) fprintf(f, "%02X", p[i]);
  fputc('\n', f);
}
static int generate(FILE *f)
{
  uint8_t nonce[64], seed[64], pk[784], sk[1585], ct[768], ss[16], recovered[16];
  DRNG_ctx seeds, algorithm;
  for (unsigned i = 0; i < 64; i += 4) memcpy(nonce + i, "seed", 4);
  if (init_random_number(&seeds, nonce, sizeof(nonce)) != 0) return -1;
  for (unsigned i = 0; i < 10; ++i) {
    if (get_random_number(&seeds, seed, 512) != 0 ||
        init_random_number(&algorithm, seed, sizeof(seed)) != 0) return -1;
    fprintf(f, "Count = %u\nSeed_Len = 64\n", i);
    hex(f, "Seed", seed, sizeof(seed));
    if (pqc_bwkem_keypair_with_rng(pk,sizeof(pk),sk,sizeof(sk),drng_bytes,&algorithm)) return -1;
    fprintf(f, "PK_Len = %zu\n", sizeof(pk)); hex(f, "PK",pk,sizeof(pk));
    fprintf(f, "SK_Len = %zu\n", sizeof(sk)); hex(f, "SK",sk,sizeof(sk));
    if (pqc_bwkem_encaps_with_rng(ct,sizeof(ct),ss,sizeof(ss),pk,sizeof(pk),drng_bytes,&algorithm)) return -1;
    fprintf(f, "CT_Len = %zu\n", sizeof(ct)); hex(f,"CT",ct,sizeof(ct));
    fprintf(f, "SS_Len = %zu\n", sizeof(ss)); hex(f,"SS",ss,sizeof(ss));
    if (pqc_bwkem_decaps_checked(recovered,sizeof(recovered),ct,sizeof(ct),sk,sizeof(sk)) ||
        memcmp(ss,recovered,sizeof(ss))) return -1;
    fputc('\n',f);
  }
  return ferror(f) ? -1 : 0;
}
int main(int argc, char **argv)
{
  if (argc == 2 && strcmp(argv[1], "--emit") == 0) return generate(stdout) != 0;
  if (pqc_test_sha256_selftest() != 0) return 1;
  FILE *f = pqc_test_tmpfile();
  if (f == NULL) return 1;
  char digest[65];
  int rc = generate(f);
  if (rc == 0) rc = pqc_test_kat_digest(f, 0, digest);
  if (rc == 0 && strcmp(digest,"6ec25ac26bf5c6901b8134545c1451cedcba71bfbf3753703643f564f0d8059c")) {
    fprintf(stderr,"BW-KEM KAT mismatch: %s\n",digest); rc = -1;
  }
  if (fclose(f) != 0) rc = -1;
  if (rc == 0) puts("BW-KEM C128: all 10 official KAT records match");
  return rc != 0;
}
