#include "operation.h"
#include <stdint.h>
#include <string.h>
#include "encoding.h"

#include "utils.h"
#include "utilsx1.h"
#include "hash.h"
#include "thash.h"
#include "wots.h"
#include "wotsx1.h"
#include "address.h"
#include "params.h"

// TODO clarify address expectations, and make them more uniform.
// TODO i.e. do we expect types to be set already?
// TODO and do we expect modifications or copies?

/**
 * Computes the chaining function.
 * out and in have to be n-byte arrays.
 *
 * Interprets in as start-th value of the chain.
 * addr has to contain the address of the chain.
 */
const unsigned int wots_w[]    = SPX_WOTS_W_ARRAY;

static void gen_chain(unsigned char *out, const unsigned char *in,
                      unsigned int start, unsigned int steps,
                      const unsigned char *pub_seed, uint32_t addr[8],uint32_t chain_idx, ca_operation *op)
{
    uint32_t i;

    /* Initialize out with the value at position 'start'. */
    memcpy(out, in, SPX_N);

    /* Iterate 'steps' calls to the hash function. */
    for (i = start; i < (start + steps) && i < wots_w[SPX_WOTS_LEN-1-chain_idx]; i++)
    {
        set_hash_addr(addr, i);
        thash(out, out, 1, pub_seed, addr, op);
    }
}


/* Takes a message and derives the matching chain lengths. */

/**
 * Takes a WOTS signature and an n-byte message, computes a WOTS public key.
 *
 * Writes the computed public key to 'pk'.
 */
void wots_pk_from_sig(unsigned char *pk,
                      const unsigned char *sig, const unsigned char *msg,
                      const unsigned char *pub_seed, uint32_t addr[8], ca_operation *op)
{
    unsigned int lengths[SPX_WOTS_LEN];
    uint32_t i;

    chain_lengths(lengths, msg, op);

    for (i = 0; i < SPX_WOTS_LEN; i++)
    {
        set_chain_addr(addr, i);
        gen_chain(pk + i * SPX_N, sig + i * SPX_N,
                  lengths[i], wots_w[SPX_WOTS_LEN-1-i] - 1 - lengths[i], pub_seed, addr,i, op);
    }
}

void chain_lengths(unsigned int *lengths,const unsigned char *msg,ca_operation *op)
{
    if(ccalpha_encode(lengths,msg)){op->failed=1;memset(lengths,0,SPX_WOTS_LEN*sizeof(*lengths));}
}
