/* The original zero-identity wrapper's complete ten-record schedule is only
 * a byte-compatibility oracle. Public sessions require explicit distinct IDs. */
#include "../../alg/ngcc_nev_ake/internal.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
#include <stdio.h>
#include <string.h>

static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx, out, (unsigned long long)n*8); }
static void hex(FILE *f, const char *name, const uint8_t *p, size_t n)
{
    fprintf(f, "%s = ", name);
    for (size_t i=0; i<n; ++i) fprintf(f, "%02X", p[i]);
    fputc('\n', f);
}
static void field(FILE *f, const char *name, const uint8_t *p, size_t n)
{ fprintf(f, "%s_Len = %zu\n", name, n); hex(f, name, p, n); }
static int generate(FILE *f)
{
    uint8_t nonce[64], seed[64], pka[672], pkb[672], ska[1360], skb[1360];
    uint8_t sta[2032], stb[16], m1[1344], m2[1344], ssa[16], id[16]={0};
    DRNG_ctx seeds, algorithm;
    pqc_ngcc_rng rng;
    for (unsigned i=0; i<64; i+=4) memcpy(nonce+i, "seed", 4);
    if (init_random_number(&seeds, nonce, 64)) return -1;
    for (unsigned i=0; i<10; ++i) {
        if (get_random_number(&seeds, seed, 512) || init_random_number(&algorithm, seed, 64) ||
            pqc_ngcc_rng_init(&rng, random_bytes, &algorithm)) return -1;
        fprintf(f, "Count = %u\nSeed_Len = 64\n", i); hex(f, "Seed", seed, 64);
        fprintf(f, "Pass_Num = 2\n");
        if (pqc_nev_keypair_with_rng(pka, 672, ska, 1360, random_bytes, &algorithm)) return -1;
        field(f, "PKa", pka, 672); field(f, "SKa", ska, 1360);
        memset(sta, 0, sizeof(sta)); field(f, "Init_Sta", sta, sizeof(sta));
        if (pqc_nev_keypair_with_rng(pkb, 672, skb, 1360, random_bytes, &algorithm)) return -1;
        field(f, "PKb", pkb, 672); field(f, "SKb", skb, 1360);
        memset(stb, 0, sizeof(stb)); field(f, "Init_Stb", stb, sizeof(stb));
        if (pqc_nev_pass1(m1, sta, pkb, &rng)) return -1;
        field(f, "Pass1_Sta", sta, sizeof(sta)); field(f, "M1", m1, sizeof(m1));
        if (pqc_nev_pass2(m2, stb, skb, pka, m1, id, id, &rng)) return -1;
        field(f, "Pass2_Stb", stb, sizeof(stb)); field(f, "M2", m2, sizeof(m2));
        if (pqc_nev_finish(ssa, ska, sta, m2, id, id) || memcmp(ssa, stb, 16)) return -1;
        field(f, "SS", ssa, 16); fputc('\n', f);
        pqc_ngcc_rng_clear(&rng);
    }
    return ferror(f) ? -1 : 0;
}
int main(int argc, char **argv)
{
    if (argc==2 && !strcmp(argv[1], "--emit")) return generate(stdout)!=0;
    (void)pqc_test_normalize_crlf;
    if (pqc_test_sha256_selftest()) return 1;
    FILE *f = pqc_test_tmpfile();
    if (!f) return 1;
    char digest[65];
    int rc = generate(f);
    if (!rc) rc = pqc_test_kat_digest(f, 0, digest);
    if (!rc && strcmp(digest, "04b0e480e1a0f78a6463fd54543eeb72ccdbc88d00d0691063a88d2608740dc6")) {
        fprintf(stderr, "NEV-AKE-R1 KAT mismatch: %s\n", digest); rc = -1;
    }
    if (fclose(f)) rc = -1;
    if (!rc) puts("NEV-AKE-R1: 10 full reference records match the pinned strict KAT digest");
    return rc != 0;
}
