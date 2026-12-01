#include "operation.h"
#include <stddef.h>
#include <string.h>
#include <stdint.h>

#include "api.h"
#include "params.h"
#include "wots.h"
#include "fors.h"
#include "hash.h"
#include "thash.h"
#include "address.h"
#include "util/ct.h"
#include "utils.h"
#include "merkle.h"

/*
 * Returns the length of a secret key, in bytes
 */

/*
 * Returns the length of a public key, in bytes
 */

/*
 * Returns the length of a signature, in bytes
 */

/*
 * Returns the length of the seed required to generate a key pair, in bytes
 */

/*
 * Generates an SPX key pair given a seed of length
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 */
int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                             const unsigned char *seed, ca_operation *op)
{
    /* Initialize SK_SEED, SK_PRF and PUB_SEED from seed. */
    memcpy(sk, seed, CRYPTO_SEEDBYTES);

    memcpy(pk, sk + 2*SPX_N, SPX_N);

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(pk, sk, op);

    /* Compute root node of the top-most subtree. */
    merkle_gen_root(sk + 3*SPX_N, sk, sk + 2*SPX_N, op);

    memcpy(pk + SPX_N, sk + 3*SPX_N, SPX_N);

    return 0;
}

/*
 * Generates an SPX key pair.
 * Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]
 * Format pk: [PUB_SEED || root]
 */
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk, ca_operation *op)
{
  unsigned char seed[CRYPTO_SEEDBYTES];
  if(pqc_ngcc_rng_bytes(&op->rng,seed,CRYPTO_SEEDBYTES)){op->failed=1;return -1;}
  int rc=crypto_sign_seed_keypair(pk, sk, seed, op);
  pqc_secure_clear(seed,sizeof(seed));
  if(rc || op->failed)return -1;

  return 0;
}

/**
 * Returns an array containing a detached signature.
 */
int crypto_sign_signature(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen, const uint8_t *sk, ca_operation *op)
{
    const unsigned char *sk_seed = sk;
    const unsigned char *sk_prf = sk + SPX_N;
    const unsigned char *pk = sk + 2*SPX_N;
    const unsigned char *pub_seed = pk;

    unsigned char optrand[SPX_N];
    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char root[SPX_N];
    unsigned long long i;
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(pub_seed, sk_seed, op);

    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);

    /* Optionally, signing can be made non-deterministic using optrand.
       This can help counter side-channel attacks that would benefit from
       getting a large number of traces when the signer uses the same nodes. */
    if(pqc_ngcc_rng_bytes(&op->rng,optrand,SPX_N)){op->failed=1;return -1;}
    /* Compute the digest randomization value. */
    gen_message_random(sig, sk_prf, optrand, m, mlen, op);

    /* Derive the message digest and leaf index from R, PK and M. */
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, op);
    sig += SPX_N;

    set_tree_addr(wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);

    /* Sign the message hash using FORS. */
    fors_sign(sig, root, mhash, sk_seed, pub_seed, wots_addr, op);

    sig += SPX_FORS_BYTES;

    uint32_t merkle_tree_heights[SPX_D];
    uint32_t num_k = SPX_FULL_HEIGHT - SPX_TREE_HEIGHT*SPX_D;
    for (uint32_t j = 0; j < num_k; j++) {
        merkle_tree_heights[j] = SPX_TREE_HEIGHT+1;
    }
    for (uint32_t j = num_k; j < SPX_D; j++) {
        merkle_tree_heights[j] = SPX_TREE_HEIGHT;
    }

    for (i = 0; i < SPX_D; i++) {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);

        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr(wots_addr, idx_leaf);

        merkle_sign(sig, root, sk_seed, pub_seed, wots_addr, tree_addr, idx_leaf,merkle_tree_heights[i], op);

        sig += SPX_WOTS_BYTES + merkle_tree_heights[i] * SPX_N;

        /* Update the indices for the next layer. */
        if (i + 1 < SPX_D) {
            idx_leaf = (tree & ((1 << merkle_tree_heights[i + 1]) - 1));
            tree = tree >> merkle_tree_heights[i + 1];
        }
    }

    *siglen = SPX_BYTES;
    pqc_secure_clear(optrand,sizeof(optrand));
    if(op->failed)return -1;

    return 0;
}

/**
 * Verifies a detached signature and message under a given public key.
 */
int crypto_sign_verify(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen, const uint8_t *pk, ca_operation *op)
{
    const unsigned char *pub_seed = pk;
    const unsigned char *pub_root = pk + SPX_N;
    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char wots_pk[SPX_WOTS_BYTES];
    unsigned char root[SPX_N];
    unsigned char leaf[SPX_N];
    unsigned int i;
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};
    uint32_t wots_pk_addr[8] = {0};

    if (siglen != SPX_BYTES) {
        return -1;
    }

    /* This hook allows the hash function instantiation to do whatever
       preparation or computation it needs, based on the public seed. */
    initialize_hash_function(pub_seed, NULL, op);

    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);
    set_type(wots_pk_addr, SPX_ADDR_TYPE_WOTSPK);

    /* Derive the message digest and leaf index from R || PK || M. */
    /* The additional SPX_N is a result of the hash domain separator. */
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, op);
    sig += SPX_N;

    /* Layer correctly defaults to 0, so no need to set_layer_addr */
    set_tree_addr(wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);

    fors_pk_from_sig(root, sig, mhash, pub_seed, wots_addr, op);

    sig += SPX_FORS_BYTES;

    uint32_t merkle_tree_heights[SPX_D];
    uint32_t num_k = SPX_FULL_HEIGHT - SPX_TREE_HEIGHT*SPX_D;
    for (uint32_t j = 0; j < num_k; j++) {
        merkle_tree_heights[j] = SPX_TREE_HEIGHT+1;
    }
    for (uint32_t j = num_k; j < SPX_D; j++) {
        merkle_tree_heights[j] = SPX_TREE_HEIGHT;
    }

    /* For each subtree.. */
    for (i = 0; i < SPX_D; i++) {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);

        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr(wots_addr, idx_leaf);

        copy_keypair_addr(wots_pk_addr, wots_addr);

        /* The WOTS public key is only correct if the signature was correct. */
        /* Initially, root is the FORS pk, but on subsequent iterations it is
           the root of the subtree below the currently processed subtree. */

        wots_pk_from_sig(wots_pk, sig, root, pub_seed, wots_addr, op);
        sig += SPX_WOTS_BYTES;

        /* Compute the leaf node using the WOTS public key. */
        thash(leaf, wots_pk, SPX_WOTS_LEN, pub_seed, wots_pk_addr, op);

        /* Compute the root node of this subtree. */
        compute_root(root, leaf, idx_leaf, 0, sig, merkle_tree_heights[i],
                     pub_seed, tree_addr, op);

        sig += merkle_tree_heights[i] * SPX_N;

        /* Update the indices for the next layer. */
        if (i + 1 < SPX_D) {
            idx_leaf = (tree & ((1 << merkle_tree_heights[i + 1]) - 1));
            tree = tree >> merkle_tree_heights[i + 1];
        }
    }

    /* Check if the root node equals the root node in the public key. */
    if (op->failed || !pqc_ct_equal(root, pub_root, SPX_N)) {
        return -1;
    }

    return 0;
}


/**
 * Returns an array containing the signature followed by the message.
 */

/**
 * Verifies a given signature-message pair under a given public key.
 */
