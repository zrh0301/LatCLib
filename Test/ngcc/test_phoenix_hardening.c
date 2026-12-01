#include "reference/api.h"
#include "reference/hash.h"
#include "reference/gwots.h"
#include "reference/tfors.h"
#include "reference/octopus.h"
#include "reference/thash.h"
#include "core/pqc_signature.h"
#include "ngcc/drng.h"
#include "test_phoenix_avx2_vector.h"
#include <stdio.h>
#include <string.h>

extern const pqc_signature *pqc_ngcc_phoenix_algorithm(void);
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "Phoenix hardening line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static int fail_pool, fail_sampler, fail_counter, fail_system;
static unsigned counter_trials;
void __real_shake256(unsigned char *, size_t, const unsigned char *, size_t);
void __wrap_shake256(unsigned char *out, size_t n, const unsigned char *in, size_t inlen)
{
    if (fail_pool && n == 512) { memset(out, 0, n); return; }
    __real_shake256(out, n, in, inlen);
}
int __real_pqc_ngcc_phoenix_h2_generate_indices(uint32_t *, const unsigned char *, const spx_ctx *);
int __wrap_pqc_ngcc_phoenix_h2_generate_indices(uint32_t *out, const unsigned char *in, const spx_ctx *ctx)
{
    if (fail_sampler) { out[0] = UINT32_MAX; return -1; }
    return __real_pqc_ngcc_phoenix_h2_generate_indices(out, in, ctx);
}
unsigned __real_pqc_ngcc_phoenix_chain_lengths(unsigned *, const unsigned char *);
unsigned __wrap_pqc_ngcc_phoenix_chain_lengths(unsigned *out, const unsigned char *in)
{
    if (fail_counter) { ++counter_trials; memset(out, 0, SPX_GWOTS_LEN * sizeof(*out)); return 0; }
    return __real_pqc_ngcc_phoenix_chain_lengths(out, in);
}
void __real_pqc_ngcc_phoenix_thash_fin(unsigned char *, const unsigned char *, unsigned,
                                      const spx_ctx *, uint32_t[8], const unsigned char *);
void __wrap_pqc_ngcc_phoenix_thash_fin(unsigned char *out, const unsigned char *in, unsigned n,
                                      const spx_ctx *ctx, uint32_t addr[8], const unsigned char *mask)
{
    if (fail_counter) { memset(out, 0, SPX_N); return; }
    __real_pqc_ngcc_phoenix_thash_fin(out, in, n, ctx, addr, mask);
}
int __real_pqc_randombytes(uint8_t *, size_t, pqc_rng_func, void *);
int __wrap_pqc_randombytes(uint8_t *out, size_t n, pqc_rng_func rng, void *ctx)
{
    if (fail_system && !rng) { if (n) out[0] = 0x42; return -1; }
    return __real_pqc_randombytes(out, n, rng, ctx);
}
static int drng(void *ctx, uint8_t *out, size_t n) { return get_random_number(ctx, out, n * 8); }
static int partial_failure(void *ctx, uint8_t *out, size_t n)
{
    (void)ctx;
    if (n) out[0] = 0x7d;
    return -1;
}
static int filled(const uint8_t *p, size_t n, uint8_t x)
{
    for (size_t i = 0; i < n; ++i) if (p[i] != x) return 0;
    return 1;
}

static size_t unhex(uint8_t *out, const char *s)
{
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; ++i) {
        unsigned x = (unsigned)(s[2*i] <= '9' ? s[2*i] - '0' : s[2*i] - 'a' + 10);
        unsigned y = (unsigned)(s[2*i+1] <= '9' ? s[2*i+1] - '0' : s[2*i+1] - 'a' + 10);
        out[i] = (uint8_t)((x << 4) | y);
    }
    return n;
}

static int interop_vector(void)
{
    uint8_t pk[32], message[56], signature[SPX_BYTES + 56], output[56];
    size_t n = 0, opened = 0;
    CHECK(unhex(pk, phoenix_avx2_pk) == sizeof(pk));
    CHECK(unhex(message, phoenix_avx2_message) == sizeof(message));
    for (size_t i = 0; i < sizeof(phoenix_avx2_signature) / sizeof(phoenix_avx2_signature[0]); ++i)
        n += unhex(signature + n, phoenix_avx2_signature[i]);
    CHECK(n == 13882 && n > SPX_REFERENCE_BYTES);
    CHECK(!pqc_ngcc_phoenix_verify(signature, n, message, sizeof(message), pk));
    memcpy(signature + n, message, sizeof(message));
    CHECK(!pqc_ngcc_phoenix_algorithm()->open(output, &opened, signature, n + sizeof(message), pk));
    CHECK(opened == sizeof(message) && !memcmp(output, message, sizeof(message)));
    return 0;
}

/* Independent DP maximizes authentication nodes over all distributions of k
 * distinct leaves between left/right subtrees. A separate bitmap traversal
 * certifies an explicit extremal layout, including distinct TFORS residues. */
static int allocation_bound(void)
{
    int dp[13][20];
    uint32_t indices[19], actual;
    unsigned char nodes[4096] = {0}, residues[32] = {0};
    unsigned reference = 0;
    for (unsigned h = 0; h <= 12; ++h)
        for (unsigned k = 0; k <= 19; ++k) dp[h][k] = -10000;
    dp[0][0] = dp[0][1] = 0;
    for (unsigned h = 1; h <= 12; ++h) {
        dp[h][0] = 0;
        for (unsigned k = 1; k <= 19; ++k)
            for (unsigned left = 0; left <= k; ++left) {
                int value = dp[h-1][left] + dp[h-1][k-left] + (left == 0 || left == k);
                if (value > dp[h][k]) dp[h][k] = value;
            }
    }
    CHECK(dp[12][19] == 146);
    for (unsigned i = 0; i < 19; ++i) {
        unsigned leaf = (i % 16) * 256 + (i / 16) * 128 + i;
        nodes[leaf] = 1;
        CHECK(!residues[leaf % 32]); residues[leaf % 32] = 1;
    }
    for (unsigned i = 0, k = 0; i < 4096; ++i) if (nodes[i]) indices[k++] = i;
    for (unsigned width = 4096; width > 1; width /= 2)
        for (unsigned i = 0; i < width; i += 2) {
            reference += nodes[i] != nodes[i+1];
            nodes[i/2] = nodes[i] || nodes[i+1];
        }
    octopus_compute_auth_count(indices, 19, &actual);
    CHECK(reference == 146 && actual == reference);
    CHECK(SPX_FIXED_BYTES == 11514 && SPX_BYTES == 14154);
    return 0;
}

int main(void)
{
    const pqc_signature *a = pqc_ngcc_phoenix_algorithm();
    uint8_t seed[64] = {0}, pk[SPX_PK_BYTES], sk[SPX_SK_BYTES];
    uint8_t sig[SPX_BYTES + 1], bad[SPX_BYTES + 32], out[SPX_BYTES + 32];
    uint8_t message[32] = {0, 0xff, 0x80, 7}, saved_pk[SPX_PK_BYTES], saved_sk[SPX_SK_BYTES];
    DRNG_ctx rng;
    spx_ctx ctx = {0};
    uint32_t indices[SPX_TFORS_K];
    size_t siglen = 0, n, parsed;
    CHECK(!allocation_bound());
    CHECK(!interop_vector());
    CHECK(!init_random_number(&rng, seed, sizeof(seed)));
    CHECK(!pqc_ngcc_phoenix_keypair_rng(pk, sk, drng, &rng));
    CHECK(!pqc_ngcc_phoenix_signature_rng(sig, &siglen, message, sizeof(message), sk, drng, &rng));
    CHECK(siglen <= SPX_REFERENCE_BYTES && siglen < SPX_BYTES);
    CHECK(!pqc_ngcc_phoenix_verify(sig, siglen, message, sizeof(message), pk));
    CHECK(!pqc_ngcc_phoenix_signature_length(sig, siglen, &parsed) && parsed == siglen);
    memcpy(saved_pk, pk, sizeof(pk)); memcpy(saved_sk, sk, sizeof(sk));

    for (size_t cut = 0; cut < SPX_N + COUNTER_SIZE + 2; ++cut)
        CHECK(pqc_ngcc_phoenix_verify(sig, cut, message, sizeof(message), pk));
    CHECK(pqc_ngcc_phoenix_verify(sig, siglen - 1, message, sizeof(message), pk));
    sig[siglen] = 0;
    CHECK(pqc_ngcc_phoenix_verify(sig, siglen + 1, message, sizeof(message), pk));
    for (unsigned field = 0; field < 6; ++field) {
        static const unsigned values[] = {0, 288, 305, 2656, 65535, 304};
        memcpy(bad, sig, siglen);
        bad[20] = (uint8_t)(values[field] >> 8); bad[21] = (uint8_t)values[field];
        CHECK(pqc_ngcc_phoenix_verify(bad, siglen, message, sizeof(message), pk));
    }
    for (size_t i = 0; i < siglen; i += siglen - 1) {
        sig[i] ^= 1;
        CHECK(pqc_ngcc_phoenix_verify(sig, siglen, message, sizeof(message), pk));
        sig[i] ^= 1;
    }
    message[1] ^= 1;
    CHECK(pqc_ngcc_phoenix_verify(sig, siglen, message, sizeof(message), pk));
    message[1] ^= 1;

    /* All-zero pool deterministically exhausts the real sampler; its caller
     * must not write even one output index (the original caller did). */
    memset(indices, 0xa5, sizeof(indices)); fail_pool = 1;
    CHECK(message_to_indices(indices, message, &ctx));
    CHECK(filled((uint8_t *)indices, sizeof(indices), 0xa5));
    fail_pool = 0;
    fail_sampler = 1;
    memset(out, 0xa5, sizeof(out)); n = 123;
    CHECK(pqc_ngcc_phoenix_signature_rng(out, &n, message, sizeof(message), sk, drng, &rng));
    CHECK(n == 123 && filled(out, sizeof(out), 0xa5));
    CHECK(pqc_ngcc_phoenix_verify(sig, siglen, message, sizeof(message), pk));
    fail_sampler = 0;

    fail_counter = 1; counter_trials = 0;
    CHECK(pqc_ngcc_phoenix_signature_rng(out, &n, message, sizeof(message), sk, drng, &rng));
    CHECK(counter_trials == (1u << 20) && n == 123 && filled(out, sizeof(out), 0xa5));
    fail_counter = 0;

    CHECK(pqc_ngcc_phoenix_keypair_rng(pk, sk, partial_failure, NULL));
    CHECK(!memcmp(pk, saved_pk, sizeof(pk)) && !memcmp(sk, saved_sk, sizeof(sk)));
    CHECK(pqc_ngcc_phoenix_signature_rng(out, &n, message, sizeof(message), sk, partial_failure, NULL));
    CHECK(n == 123 && filled(out, sizeof(out), 0xa5));
    fail_system = 1;
    CHECK(a->keypair(pk, sk));
    CHECK(!memcmp(pk, saved_pk, sizeof(pk)) && !memcmp(sk, saved_sk, sizeof(sk)));
    CHECK(a->sign(out, &n, message, sizeof(message), sk));
    CHECK(n == 123 && filled(out, sizeof(out), 0xa5));
    fail_system = 0;

    CHECK(a->sign(out, &n, NULL, 1, sk));
    CHECK(a->sign(out, &n, message, SIZE_MAX, sk));
    CHECK(a->sign(out, NULL, message, sizeof(message), sk));
    CHECK(a->keypair(NULL, sk));
    CHECK(pqc_ngcc_phoenix_verify(sig, siglen, NULL, 1, pk));
    CHECK(pqc_ngcc_phoenix_verify(sig, siglen, message, SIZE_MAX, pk));
    CHECK(pqc_ngcc_phoenix_verify(NULL, siglen, message, 1, pk));
    CHECK(filled(out, sizeof(out), 0xa5));
    for (unsigned empty = 0; empty < 2; ++empty) {
        size_t mlen = empty ? 0 : sizeof(message), opened = 321;
        CHECK(!a->sign(bad, &n, empty ? NULL : message, mlen, sk));
        CHECK(n <= SPX_BYTES + mlen);
        CHECK(!a->open(out, &opened, bad, n, pk) && opened == mlen);
        CHECK(!memcmp(out, message, mlen));
        bad[n] = 1;
        memset(out, 0xa5, sizeof(out)); opened = 321;
        CHECK(a->open(out, &opened, bad, n + 1, pk));
        CHECK(opened == 321 && filled(out, sizeof(out), 0xa5));
        CHECK(a->open(out, &opened, bad, n - 1, pk));
        CHECK(opened == 321 && filled(out, sizeof(out), 0xa5));
    }
    puts("Phoenix hardening: sampler exhaustion, 2^20 search exhaustion, partial/system RNG failures, atomic output, length/canonical/tamper/empty/binary tests and independent maximum bound passed");
    return 0;
}
