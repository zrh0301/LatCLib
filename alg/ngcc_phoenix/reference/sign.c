/* Phoenix-SHAKE-128f reference signature format, NGCC sign-19.
 * The hash/XMSS/TFORS components derive from ngcc-dev/ngcc-harness commit
 * 12facd9ffd2909f546b04cef427d425f5d615043. RNG state is caller-local.
 * Failure paths never commit partial keys, signatures, or output lengths.
 */
#include "api.h"
#include "counter.h"
#include "gwots.h"
#include "tfors.h"
#include "octopus.h"
#include "hash.h"
#include "thash.h"
#include "address.h"
#include "utils.h"
#include "merkle.h"
#include "util/secure_clear.h"
#include <string.h>

int pqc_ngcc_phoenix_signature_length(const uint8_t *sig, size_t available,
                                     size_t *siglen)
{
    size_t tfors_len;
    if (!sig || !siglen || available < SPX_N + COUNTER_SIZE + 2)
        return -1;
    tfors_len = (size_t)bytes_to_ull(sig + SPX_N + COUNTER_SIZE, 2);
    if (tfors_len < SPX_TFORS_K * SPX_N ||
        tfors_len > SPX_TFORS_VERIFY_MAX || tfors_len % SPX_N != 0 ||
        available < SPX_FIXED_BYTES + tfors_len)
        return -1;
    *siglen = SPX_FIXED_BYTES + tfors_len;
    return 0;
}

int pqc_ngcc_phoenix_keypair_rng(uint8_t *pk, uint8_t *sk,
                                pqc_rng_func rng, void *rng_ctx)
{
    spx_ctx ctx;
    uint8_t temp_sk[SPX_SK_BYTES], temp_pk[SPX_PK_BYTES];
    int status = -1;
    if (!pk || !sk) return -1;
    if (pqc_randombytes(temp_sk, 3 * SPX_N, rng, rng_ctx)) goto cleanup;
    memcpy(ctx.sk_seed, temp_sk, SPX_N);
    memcpy(ctx.pub_seed, temp_sk + 2 * SPX_N, SPX_N);
    initialize_hash_function(&ctx);
    if (merkle_gen_root(temp_sk + 3 * SPX_N, &ctx)) goto cleanup;
    memcpy(temp_pk, temp_sk + 2 * SPX_N, SPX_PK_BYTES);
    memcpy(pk, temp_pk, SPX_PK_BYTES);
    memcpy(sk, temp_sk, SPX_SK_BYTES);
    status = 0;
cleanup:
    pqc_secure_clear(temp_sk, sizeof(temp_sk));
    pqc_secure_clear(temp_pk, sizeof(temp_pk));
    pqc_secure_clear(&ctx, sizeof(ctx));
    return status;
}

int pqc_ngcc_phoenix_signature_rng(uint8_t *sig, size_t *siglen,
                                  const uint8_t *m, size_t mlen,
                                  const uint8_t *sk,
                                  pqc_rng_func rng, void *rng_ctx)
{
    spx_ctx ctx;
    uint8_t tmp[SPX_BYTES], optrand[SPX_N], mhash[SPX_TFORS_MSG_BYTES];
    uint8_t root[SPX_N];
    uint8_t *out = tmp;
    uint32_t indices[SPX_TFORS_K], auth_count, idx_leaf, counter = 0;
    uint32_t gwots_addr[8] = {0}, tree_addr[8] = {0};
    uint64_t tree;
    size_t tfors_len;
    int status = -1;
    if (!sig || !siglen || !sk || (!m && mlen) || mlen > SIZE_MAX - SPX_BYTES)
        return -1;
    if (pqc_randombytes(optrand, sizeof(optrand), rng, rng_ctx)) goto cleanup;
    memcpy(ctx.sk_seed, sk, SPX_N);
    memcpy(ctx.pub_seed, sk + 2 * SPX_N, SPX_N);
    initialize_hash_function(&ctx);
    set_type(gwots_addr, SPX_ADDR_TYPE_GWOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
    gen_message_random(tmp, sk + SPX_N, optrand, m, mlen, &ctx);
    for (;;) {
        hash_message_counter(mhash, &tree, &idx_leaf, tmp, sk + 2 * SPX_N,
                             m, mlen, counter, &ctx);
        /* sign-19-7: never consume partially initialized sampler output. */
        if (message_to_indices(indices, mhash, &ctx)) goto cleanup;
        octopus_compute_auth_count(indices, SPX_TFORS_K, &auth_count);
        tfors_len = (SPX_TFORS_K + (size_t)auth_count) * SPX_N;
        if (tfors_len <= SPX_TFORS_SIG_MAX) break;
        if (counter == UINT32_MAX) goto cleanup;
        ++counter;
    }
    save_fors_counter(counter, tmp);
    out += SPX_N + COUNTER_SIZE;
    ull_to_bytes(out, 2, tfors_len);
    out += 2;
    set_tree_addr(gwots_addr, tree);
    set_keypair_addr(gwots_addr, idx_leaf);
    tfors_sign(out, root, indices, &ctx, gwots_addr);
    out += tfors_len;
    for (uint32_t i = 0; i < SPX_D; ++i) {
        uint32_t gwots_counter;
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);
        copy_subtree_addr(gwots_addr, tree_addr);
        set_keypair_addr(gwots_addr, idx_leaf);
        if (merkle_sign(out, root, &ctx, gwots_addr, tree_addr,
                        idx_leaf, &gwots_counter)) goto cleanup;
        save_gwots_counter(gwots_counter, out);
        out += SPX_GWOTS_BYTES + SPX_TREE_HEIGHT * SPX_N + COUNTER_SIZE;
        idx_leaf = (uint32_t)(tree & ((UINT64_C(1) << SPX_TREE_HEIGHT) - 1));
        tree >>= SPX_TREE_HEIGHT;
    }
    memcpy(sig, tmp, (size_t)(out - tmp));
    *siglen = (size_t)(out - tmp);
    status = 0;
cleanup:
    pqc_secure_clear(tmp, sizeof(tmp));
    pqc_secure_clear(optrand, sizeof(optrand));
    pqc_secure_clear(root, sizeof(root));
    pqc_secure_clear(&ctx, sizeof(ctx));
    return status;
}

int pqc_ngcc_phoenix_verify(const uint8_t *sig, size_t siglen,
                           const uint8_t *m, size_t mlen, const uint8_t *pk)
{
    spx_ctx ctx = {0};
    uint8_t mhash[SPX_TFORS_MSG_BYTES], gwots_pk[SPX_GWOTS_BYTES];
    uint8_t root[SPX_N], leaf[SPX_N];
    uint32_t indices[SPX_TFORS_K], auth_count, idx_leaf;
    uint32_t gwots_addr[8] = {0}, tree_addr[8] = {0}, gwots_pk_addr[8] = {0};
    uint64_t tree;
    size_t expected, tfors_len;
    if (!pk || (!m && mlen) || mlen > SIZE_MAX - SPX_BYTES ||
        pqc_ngcc_phoenix_signature_length(sig, siglen, &expected) ||
        siglen != expected) return -1;
    tfors_len = siglen - SPX_FIXED_BYTES;
    memcpy(ctx.pub_seed, pk, SPX_N);
    initialize_hash_function(&ctx);
    set_type(gwots_addr, SPX_ADDR_TYPE_GWOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
    set_type(gwots_pk_addr, SPX_ADDR_TYPE_GWOTSPK);
    hash_message_counter(mhash, &tree, &idx_leaf, sig, pk, m, mlen,
                         get_fors_counter(sig), &ctx);
    if (message_to_indices(indices, mhash, &ctx)) return -1;
    octopus_compute_auth_count(indices, SPX_TFORS_K, &auth_count);
    if (tfors_len != (SPX_TFORS_K + (size_t)auth_count) * SPX_N) return -1;
    sig += SPX_N + COUNTER_SIZE + 2;
    set_tree_addr(gwots_addr, tree);
    set_keypair_addr(gwots_addr, idx_leaf);
    tfors_pk_from_sig(root, sig, indices, &ctx, gwots_addr);
    sig += tfors_len;
    for (uint32_t i = 0; i < SPX_D; ++i) {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);
        copy_subtree_addr(gwots_addr, tree_addr);
        set_keypair_addr(gwots_addr, idx_leaf);
        copy_keypair_addr(gwots_pk_addr, gwots_addr);
        if (gwots_pk_from_sig(gwots_pk, sig, root, &ctx, gwots_addr,
                              get_gwots_counter(sig))) return -1;
        sig += SPX_GWOTS_BYTES;
        thash(leaf, gwots_pk, SPX_GWOTS_LEN, &ctx, gwots_pk_addr);
        compute_root(root, leaf, idx_leaf, 0, sig, SPX_TREE_HEIGHT, &ctx, tree_addr);
        sig += SPX_TREE_HEIGHT * SPX_N + COUNTER_SIZE;
        idx_leaf = (uint32_t)(tree & ((UINT64_C(1) << SPX_TREE_HEIGHT) - 1));
        tree >>= SPX_TREE_HEIGHT;
    }
    return memcmp(root, pk + SPX_N, SPX_N) ? -1 : 0;
}
