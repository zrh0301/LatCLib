/* Reproduces the ICCS KAT_SIG schedule for FlexTree and compares the result
 * byte for byte with the vector file shipped in the submission package.
 *
 * The FlexTree reference, like DOVE, draws its randomness from a file-scope
 * DRNG context that the KAT driver seeds before every count. The adapter
 * renames that context to pqc_ngcc_flextree_drng so coexisting NGCC modules
 * cannot share state; this test seeds it exactly as the submission driver
 * does, then calls the reference entry points directly. */

#include "SIG_AlgorithmInstance.h"
#include "ngcc/drng.h"
#include "test_tempfile.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SEED_LEN_BYTES 64

/* Defined by the adapter (drng_algorithm under the library's build rename). */
extern DRNG_ctx pqc_ngcc_flextree_drng;

static void print_len(FILE *f, const char *id, unsigned long long len)
{
    fprintf(f, "%s%llu\n", id, len);
}

static void print_hex(FILE *f, const char *id, const unsigned char *msg,
                      unsigned long long len)
{
    fprintf(f, "%s", id);
    for (unsigned long long i = 0; i < len; i++)
        fprintf(f, "%02X", msg[i]);
    fprintf(f, "\n");
}

static unsigned char *read_file(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    unsigned char *buf = malloc((size_t)n + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *size = (size_t)n;
    return buf;
}

static int generate(FILE *out)
{
    unsigned char nonce1[SEED_LEN_BYTES];
    unsigned char nonce2[SEED_LEN_BYTES];
    DRNG_ctx drng_seed;
    DRNG_ctx drng_msg;

    for (int i = 0; i < SEED_LEN_BYTES / 4; i++)
        memcpy(nonce1 + 4 * i, "seed", 4);
    for (int i = 0; i < SEED_LEN_BYTES / 3; i++)
        memcpy(nonce2 + 3 * i, "msg", 3);
    memcpy(nonce2 + SEED_LEN_BYTES - 1, "m", 1);
    if (init_random_number(&drng_seed, nonce1, SEED_LEN_BYTES) != 0 ||
        init_random_number(&drng_msg, nonce2, SEED_LEN_BYTES) != 0)
        return -1;

    unsigned long long pk_len = sig_get_pk_len_bytes();
    unsigned long long sk_len = sig_get_sk_len_bytes();
    unsigned long long sn_len = sig_get_sn_len_bytes();
    unsigned char *pk = calloc((size_t)pk_len, 1);
    unsigned char *sk = calloc((size_t)sk_len, 1);
    unsigned char *sn = calloc((size_t)sn_len, 1);
    unsigned char seed[SEED_LEN_BYTES];
    unsigned char m[128];
    int m_len = 56;
    int rc = 0;

    if (pk == NULL || sk == NULL || sn == NULL) {
        rc = -1;
        goto out;
    }

    for (int i = 0; i < 10; i++) {
        fprintf(out, "Count = %d\n", i);
        if (get_random_number(&drng_seed, seed, SEED_LEN_BYTES * 8) != 0 ||
            get_random_number(&drng_msg, m, (unsigned long long)m_len * 8) != 0) {
            rc = -1;
            goto out;
        }
        fprintf(out, "Seed_Len = %d\n", SEED_LEN_BYTES);
        print_hex(out, "Seed = ", seed, SEED_LEN_BYTES);

        /* The submission driver seeds the scheme DRNG with each count's seed. */
        if (init_random_number(&pqc_ngcc_flextree_drng, seed, SEED_LEN_BYTES) != 0) {
            rc = -1;
            goto out;
        }

        if (sig_keygen(pk, &pk_len, sk, &sk_len) != 0) {
            rc = -1;
            goto out;
        }
        print_len(out, "PK_Len = ", pk_len);
        print_hex(out, "PK = ", pk, pk_len);
        print_len(out, "SK_Len = ", sk_len);
        print_hex(out, "SK = ", sk, sk_len);
        fprintf(out, "M_Len = %d\n", m_len);
        print_hex(out, "M = ", m, (unsigned long long)m_len);

        if (sig_sign(sk, sk_len, m, (unsigned long long)m_len, sn, &sn_len) != 0) {
            rc = -1;
            goto out;
        }
        print_len(out, "Sn_Len = ", sn_len);
        print_hex(out, "Sn = ", sn, sn_len);

        if (sig_verify(pk, pk_len, sn, sn_len, m,
                       (unsigned long long)m_len) != 0) {
            rc = -1;
            goto out;
        }
        fprintf(out, "\n");
        m_len += 8;
    }

out:
    free(pk);
    free(sk);
    free(sn);
    return rc;
}

int main(void)
{
    int status = 1;
    unsigned char *got = NULL, *want = NULL;
    size_t want_len = 0;
    FILE *produced = pqc_test_tmpfile();
    if (produced == NULL) {
        fprintf(stderr, "cannot create temporary file\n");
        goto cleanup;
    }
    if (generate(produced) != 0) {
        fprintf(stderr, "KAT generation failed\n");
        goto cleanup;
    }

    if (fflush(produced) != 0 || fseek(produced, 0, SEEK_END) != 0) {
        fprintf(stderr, "cannot rewind temporary file\n");
        goto cleanup;
    }
    long produced_len = ftell(produced);
    if (produced_len < 0) {
        fprintf(stderr, "cannot determine generated KAT length\n");
        goto cleanup;
    }
    got = malloc(produced_len != 0 ? (size_t)produced_len : 1);
    if (got == NULL || fseek(produced, 0, SEEK_SET) != 0 ||
        fread(got, 1, (size_t)produced_len, produced) != (size_t)produced_len) {
        fprintf(stderr, "cannot read back generated KAT\n");
        goto cleanup;
    }

    want = read_file(PQC_FLEXTREE_KAT_FILE, &want_len);
    if (want == NULL) {
        fprintf(stderr, "cannot open %s\n", PQC_FLEXTREE_KAT_FILE);
        goto cleanup;
    }

    const size_t got_len = pqc_test_normalize_crlf(got, (size_t)produced_len);
    want_len = pqc_test_normalize_crlf(want, want_len);
    if (got_len != want_len ||
        memcmp(got, want, want_len) != 0) {
        size_t limit = got_len < want_len ? got_len : want_len;
        size_t i = 0;
        while (i < limit && got[i] == want[i])
            i++;
        unsigned long line = 1;
        for (size_t k = 0; k < i; k++)
            if (want[k] == '\n')
                line++;
        fprintf(stderr,
                "KAT mismatch at line %lu (offset %zu): generated %zu bytes, "
                "expected %zu bytes\n",
                line, i, got_len, want_len);
        if (i < got_len)
            fprintf(stderr, "generated: %02X\n", got[i]);
        if (i < want_len)
            fprintf(stderr, "expected : %02X\n", want[i]);
        goto cleanup;
    }

    status = 0;
cleanup:
    free(got);
    free(want);
    if (produced != NULL && fclose(produced) != 0) {
        fprintf(stderr, "cannot close generated KAT\n");
        status = 1;
    }
    if (status == 0)
        printf("FlexTree KAT matches %s (%zu bytes)\n", PQC_FLEXTREE_KAT_FILE, want_len);
    return status;
}
