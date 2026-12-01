#if !defined( MERKLE_H_ )
#define MERKLE_H_

#include <stdint.h>
#include "context.h"

/* Generate a Merkle signature (GWOTS signature followed by the Merkle */
/* authentication path) */
#define merkle_sign SPX_NAMESPACE(merkle_sign)
int merkle_sign(uint8_t *sig, unsigned char *root,
        const spx_ctx* ctx,
        uint32_t gwots_addr[8], uint32_t tree_addr[8],
        uint32_t idx_leaf, uint32_t *counter_out);

/* Compute the root node of the top-most subtree. */
#define merkle_gen_root SPX_NAMESPACE(merkle_gen_root)
int merkle_gen_root(unsigned char *root, const spx_ctx* ctx);

#endif /* MERKLE_H_ */



