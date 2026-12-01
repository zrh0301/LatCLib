#include "operation.h"
#ifndef PRGS_H
#define PRGS_H
#include "aes.h"
#include "hash.h"
#define DEFINE_PRG_AES_CTR(name) \
	typedef aes_round_keys prg_##name##_key; \
	typedef block128 prg_##name##_iv; \
	typedef block128 prg_##name##_block; \
	typedef char prg_##name##_fixed_key; \
 \
	static ALWAYS_INLINE void prg_##name##_init( \
		prg_##name##_key* restrict prgs, const prg_##name##_fixed_key* restrict fixed_key, \
		const block_secpar* restrict keys, const prg_##name##_iv* restrict ivs, \
		size_t num_keys, uint32_t num_blocks, uint32_t counter, prg_##name##_block* restrict output) \
	{ \
		(void) fixed_key; \
		aes_keygen_ctr(prgs, keys, ivs, num_keys, num_blocks, counter, output); \
	} \
	static ALWAYS_INLINE void prg_##name##_gen( \
		const prg_##name##_key* restrict prgs, const prg_##name##_fixed_key* restrict fixed_key, \
		size_t num_keys, uint32_t num_blocks, uint32_t counter, prg_##name##_block* restrict output) \
	{ \
		(void) fixed_key; \
		aes_ctr(prgs, num_keys, num_blocks, counter, output); \
	}
#define DEFINE_PRG_SHAKE(name) \
	typedef char prg_##name##_key; \
	typedef block128 prg_##name##_iv; \
	typedef block_secpar prg_##name##_block; \
	typedef struct { greatwall_operation *op; } prg_##name##_fixed_key; \
	static ALWAYS_INLINE void prg_##name##_init( \
		prg_##name##_key* restrict prgs, const prg_##name##_fixed_key* restrict fixed_key, \
		const block_secpar* restrict keys, const prg_##name##_iv* restrict ivs, \
		size_t num_keys, uint32_t num_blocks, uint32_t counter, prg_##name##_block* restrict output) \
	{ \
		(void) prgs; \
		(void) fixed_key; \
		(void) counter; \
		assert(counter == 0); \
		shake_prg(fixed_key->op, keys, ivs, num_keys, num_blocks * sizeof(block_secpar), (uint8_t*) output); \
	} \
	static ALWAYS_INLINE void prg_##name##_gen( \
		const prg_##name##_key* restrict prgs, const prg_##name##_fixed_key* restrict fixed_key, \
		size_t num_keys, uint32_t num_blocks, uint32_t counter, prg_##name##_block* restrict output) \
	{ \
 \
 \
		(void) prgs; \
		(void) fixed_key; \
		(void) counter; \
		(void) output; \
		(void) num_keys; \
		(void) num_blocks; \
		assert(num_keys == 0 || num_blocks == 0); \
	}


#define PRG_VOLE_PREFERRED_WIDTH AES_PREFERRED_WIDTH
#define PRG_VOLE_PREFERRED_WIDTH_SHIFT AES_PREFERRED_WIDTH_SHIFT
#define PRG_TREE_PREFERRED_WIDTH AES_PREFERRED_WIDTH
#define PRG_TREE_PREFERRED_WIDTH_SHIFT AES_PREFERRED_WIDTH_SHIFT
#define PRG_LEAF_PREFERRED_WIDTH_SHIFT 3
#define PRG_LEAF_PREFERRED_WIDTH (1 << PRG_LEAF_PREFERRED_WIDTH_SHIFT)
DEFINE_PRG_AES_CTR(vole)
DEFINE_PRG_AES_CTR(tree)
DEFINE_PRG_SHAKE(leaf)
static inline void init_fixed_keys(greatwall_operation *op,
    prg_tree_fixed_key *tree, prg_leaf_fixed_key *leaf, block_secpar iv) {
    (void)tree; (void)iv; leaf->op = op;
}
#endif
