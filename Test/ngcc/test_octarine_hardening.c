/* Link with --wrap=pseudoXOF and --wrap=get_random_number. Each failure is
 * injected into the actual module, covering stale-digest/mask/key findings
 * sign-16-3/-4/-5, plus all other hash expansion call sites reached here. */
#include "sign.h"
#include "core/pqc_signature.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
const pqc_signature *pqc_ngcc_octarine_algorithm(void);

static unsigned xof_calls, fail_xof;
static int fail_rng;
int __real_pseudoXOF(unsigned long long, const unsigned char *, unsigned long long, unsigned char *);
int __real_get_random_number(DRNG_ctx *, unsigned char *, unsigned long long);
int __wrap_pseudoXOF(unsigned long long bits, const unsigned char *m,
                     unsigned long long mbits, unsigned char *out)
{
    if (++xof_calls == fail_xof) return -1;
    return __real_pseudoXOF(bits, m, mbits, out);
}
int __wrap_get_random_number(DRNG_ctx *ctx, unsigned char *out, unsigned long long bits)
{
    if (fail_rng) return -1;
    return __real_get_random_number(ctx, out, bits);
}
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#x); return 1; } } while (0)
static void inject(unsigned nth) { xof_calls = 0; fail_xof = nth; }
static int all_a5(const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (p[i] != 0xa5) return 0;
    return 1;
}
static void hint_slot(uint8_t *out, unsigned slot, unsigned value)
{
    for (unsigned b = 0; b < 10; ++b) {
        unsigned bit = 10 * slot + b;
        out[bit / 8] = (uint8_t)((out[bit / 8] & ~(1u << (bit % 8))) |
                                (((value >> b) & 1) << (bit % 8)));
    }
}

static int arithmetic_reference(void)
{
    ring_element a, b, product;
    int64_t naive[RRLWR_N];
    uint32_t state = 1;
    for (unsigned pattern = 0; pattern < 3; ++pattern) {
        for (unsigned i = 0; i < RRLWR_N; ++i) {
            state = state * 1664525u + 1013904223u;
            a.x[0].coeffs[i] = (int32_t)(state & (RRLWR_SIGN_Q - 1)) - RRLWR_SIGN_Q / 2;
            state = state * 1664525u + 1013904223u;
            b.x[0].coeffs[i] = pattern == 0 ? (int32_t)(state % 8) - 4 :
                pattern == 1 ? ((i & 1) ? RRLWR_SIGN_Q / 2 - 1 : -RRLWR_SIGN_Q / 2) :
                (int32_t)(state & (RRLWR_SIGN_Q - 1)) - RRLWR_SIGN_Q / 2;
            naive[i] = 0;
        }
        for (unsigned i = 0; i < RRLWR_N; ++i)
            for (unsigned j = 0; j < RRLWR_N; ++j) {
                int64_t term = (int64_t)a.x[0].coeffs[i] * b.x[0].coeffs[j];
                if (i + j < RRLWR_N) naive[i + j] += term;
                else naive[i + j - RRLWR_N] -= term;
            }
        ring_mul32x2(&product, &a, &b);
        for (unsigned i = 0; i < RRLWR_N; ++i) {
            int32_t expected = (int32_t)((naive[i] + RRLWR_SIGN_Q / 2) & (RRLWR_SIGN_Q - 1)) - RRLWR_SIGN_Q / 2;
            CHECK(product.x[0].coeffs[i] == expected);
        }
    }
    return 0;
}

int main(void)
{
    uint8_t seed[64] = {1}, msg[3] = {1, 0, 2};
    uint8_t pk[RRLWR_SIGN_PK_LEN], sk[RRLWR_SIGN_SK_LEN], sig[RRLWR_SIGN_SIG_LEN];
    uint8_t pbad[sizeof(pk)], kbad[sizeof(sk)], sbad[sizeof(sig)];
    unsigned long long plen = 0, klen = 0, slen = 0;
    DRNG_ctx base, rng, signer;
    CHECK(init_random_number(&base, seed, sizeof(seed)) == 0);
    rng = base; inject(0);
    CHECK(sig_keygen(pk, &plen, sk, &klen, &rng) == 0);
    unsigned key_calls = xof_calls;
    signer = rng; inject(0);
    CHECK(sig_sign(sk, klen, msg, sizeof(msg), sig, &slen, &rng) == 0);
    unsigned sign_calls = xof_calls;
    inject(0);
    CHECK(sig_verify(pk, plen, sig, slen, msg, sizeof(msg)) == 0);
    unsigned verify_calls = xof_calls;
    CHECK(key_calls > 0 && sign_calls > 0 && verify_calls > 0);
    for (unsigned nth = 1; nth <= key_calls; ++nth) {
        memset(pbad, 0xa5, sizeof(pbad)); memset(kbad, 0xa5, sizeof(kbad));
        unsigned long long p = 7, k = 9; rng = base; inject(nth);
        CHECK(sig_keygen(pbad, &p, kbad, &k, &rng) != 0);
        CHECK(all_a5(pbad, sizeof(pbad)) && all_a5(kbad, sizeof(kbad)) && p == 7 && k == 9);
    }
    for (unsigned nth = 1; nth <= sign_calls; ++nth) {
        memset(sbad, 0xa5, sizeof(sbad));
        unsigned long long s = 17; rng = signer; inject(nth);
        CHECK(sig_sign(sk, klen, msg, sizeof(msg), sbad, &s, &rng) != 0);
        CHECK(all_a5(sbad, sizeof(sbad)) && s == 17);
    }
    for (unsigned nth = 1; nth <= verify_calls; ++nth) {
        inject(nth);
        CHECK(sig_verify(pk, plen, sig, slen, msg, sizeof(msg)) != 0);
    }
    inject(0); fail_rng = 1; rng = base;
    memset(pbad, 0xa5, sizeof(pbad)); memset(kbad, 0xa5, sizeof(kbad));
    CHECK(sig_keygen(pbad, &plen, kbad, &klen, &rng) != 0);
    CHECK(all_a5(pbad, sizeof(pbad)) && all_a5(kbad, sizeof(kbad)));
    rng = signer; memset(sbad, 0xa5, sizeof(sbad));
    CHECK(sig_sign(sk, klen, msg, sizeof(msg), sbad, &slen, &rng) != 0);
    CHECK(all_a5(sbad, sizeof(sbad))); fail_rng = 0;

    CHECK(sig_keygen(NULL, &plen, sk, &klen, &rng) != 0);
    CHECK(sig_keygen(pk, NULL, sk, &klen, &rng) != 0);
    CHECK(sig_keygen(pk, &plen, sk, NULL, &rng) != 0);
    CHECK(sig_sign(sk, klen - 1, msg, sizeof(msg), sbad, &slen, &rng) != 0);
    CHECK(sig_sign(sk, klen, NULL, 1, sbad, &slen, &rng) != 0);
    CHECK(sig_sign(sk, klen, msg, ULLONG_MAX, sbad, &slen, &rng) != 0);
    CHECK(sig_sign(sk, klen, msg, 1, sbad, NULL, &rng) != 0);
    CHECK(sig_verify(pk, plen - 1, sig, slen, msg, sizeof(msg)) != 0);
    CHECK(sig_verify(pk, plen, sig, slen - 1, msg, sizeof(msg)) != 0);
    CHECK(sig_verify(pk, plen, sig, slen, msg, ULLONG_MAX) != 0);
    CHECK(sig_verify(NULL, plen, sig, slen, msg, sizeof(msg)) != 0);

    /* The hint delimiter and every unused slot have a unique encoding. */
    uint8_t encoded[RRLWR_SIGN_H_LEN8] = {0}; ring_element hint;
    CHECK(ring_unpack_hint(&hint, encoded) == 0);
    hint_slot(encoded, 0, 1);
    CHECK(ring_unpack_hint(&hint, encoded) != 0);
    memset(encoded, 0, sizeof(encoded)); hint_slot(encoded, RRLWR_SIGN_OMEGA, RRLWR_SIGN_OMEGA + 1);
    CHECK(ring_unpack_hint(&hint, encoded) != 0);
    memset(encoded, 0, sizeof(encoded)); hint_slot(encoded, 0, 3); hint_slot(encoded, 1, 3); hint_slot(encoded, RRLWR_SIGN_OMEGA, 2);
    CHECK(ring_unpack_hint(&hint, encoded) != 0);
    memcpy(sbad, sig, sizeof(sig));
    memset(sbad + RRLWR_SIGN_CTILDE_LEN + RRLWR_SIGN_PACKED_Z_LEN, 0xff, RRLWR_SIGN_H_LEN8);
    CHECK(sig_verify(pk, plen, sbad, slen, msg, sizeof(msg)) != 0);
    rng = signer;
    CHECK(sig_sign(sk, klen, NULL, 0, sbad, &slen, &rng) == 0);
    CHECK(sig_verify(pk, plen, sbad, slen, NULL, 0) == 0);
    const pqc_signature *api = pqc_ngcc_octarine_algorithm();
    size_t out_len = 0;
    CHECK(api->keypair(NULL, kbad) != 0);
    CHECK(api->keypair(pbad, NULL) != 0);
    CHECK(api->sign(sbad, NULL, msg, 1, sk) != 0);
    CHECK(api->sign(sbad, &out_len, NULL, 1, sk) != 0);
    CHECK(api->sign(sbad, &out_len, msg, SIZE_MAX, sk) != 0);
    CHECK(api->open(sbad, &out_len, sig, sizeof(sig) - 1, pk) != 0);
    CHECK(api->open(sbad, NULL, sig, sizeof(sig), pk) != 0);
    CHECK(api->open(sbad, &out_len, sig, SIZE_MAX, pk) != 0);
    fail_rng = 1;
    memset(pbad, 0xa5, sizeof(pbad)); memset(kbad, 0xa5, sizeof(kbad));
    CHECK(api->keypair(pbad, kbad) != 0);
    CHECK(all_a5(pbad, sizeof(pbad)) && all_a5(kbad, sizeof(kbad)));
    memset(sbad, 0xa5, sizeof(sbad));
    CHECK(api->sign(sbad, &out_len, msg, 0, sk) != 0);
    CHECK(all_a5(sbad, sizeof(sbad))); fail_rng = 0;
    CHECK(arithmetic_reference() == 0);
    printf("Octarine: %u key, %u sign, %u verify XOF failures; RNG, lengths, canonical hints passed\n",
           key_calls, sign_calls, verify_calls);
    return 0;
}
