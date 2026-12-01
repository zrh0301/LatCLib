#include "operation.h"
#ifndef HASH_H
#define HASH_H
#include <stdint.h>
#include <string.h>
#include "block.h"
#include "operation.h"
#include "sym/keccak.h"
#include "util/secure_clear.h"
typedef struct { KECCAK1600_CTX state; greatwall_operation *op; } hash_state;
static inline int hash_init(greatwall_operation *op, hash_state *ctx) {
    memset(ctx, 0, sizeof(*ctx)); ctx->op = op;
    if (op->failed || sha3_init(&ctx->state, 0x1f, 256) != 1) { op->failed = 1; return -1; }
    return 0;
}
static inline int hash_update(hash_state *ctx, const void *in, size_t n) {
    if (ctx->op->failed || (n && !in) || sha3_update(&ctx->state, in, n) != 1) {
        ctx->op->failed = 1; return -1;
    }
    return 0;
}
static inline int hash_update_byte(hash_state *ctx, uint8_t b) { return hash_update(ctx, &b, 1); }
static inline int hash_final(hash_state *ctx, void *out, size_t n) {
    int rc = ctx->op->failed;
    if (!rc) { shake_xof_final(&ctx->state); shake_squeeze(&ctx->state, out, n); }
    else if (n) memset(out, 0, n);
    pqc_secure_clear(&ctx->state, sizeof(ctx->state)); return rc ? -1 : 0;
}
typedef struct
{
	hash_state state[4];
} hash_state_x4;

static inline void hash_init_x4(greatwall_operation *op, hash_state_x4* ctx)
{
	for (size_t i = 0; i < 4; ++i)
		hash_init(op, &ctx->state[i]);
}

static inline void hash_update_x4(hash_state_x4* ctx, const void** data, size_t size)
{
	for (size_t i = 0; i < 4; ++i)
		hash_update(&ctx->state[i], data[i], size);
}

static inline void hash_update_x4_4(
	hash_state_x4* ctx,
	const void* data0, const void* data1, const void* data2, const void* data3, size_t size)
{
	const void* data[4] = {data0, data1, data2, data3};
	hash_update_x4(ctx, data, size);
}

static inline void hash_update_x4_1(hash_state_x4* ctx, const void* data, size_t size)
{
	hash_update_x4_4(ctx, data, data, data, data, size);
}

static inline void hash_update_x4_1_byte(hash_state_x4* ctx, uint8_t b)
{
	hash_update_x4_1(ctx, &b, 1);
}

static inline void hash_init_prefix_x4(greatwall_operation *op, hash_state_x4* ctx, const uint8_t prefix)
{
	hash_init_x4(op, ctx);
	hash_update_x4_1(ctx, &prefix, sizeof(prefix));
}

static inline void hash_final_x4(hash_state_x4* ctx, void** buffer, size_t buflen)
{
	for (size_t i = 0; i < 4; ++i)
		hash_final(&ctx->state[i], buffer[i], buflen);
}

static inline void hash_final_x4_4(
	hash_state_x4* ctx, void* buffer0, void* buffer1, void* buffer2, void* buffer3, size_t buflen)
{
	void* buffer[4] = {buffer0, buffer1, buffer2, buffer3};
	hash_final_x4(ctx, buffer, buflen);
}

static inline void shake_prg(greatwall_operation *op, 
	const block_secpar* restrict keys, const block128* restrict ivs,
	size_t num_keys, size_t num_bytes, uint8_t* restrict output)
{
	size_t i;
	const size_t num_keys_x4 = num_keys & ~(size_t)3;
	for (i = 0; i < num_keys_x4; i += 4)
	{
		const void* key_arr[4];
		const void* iv_arr[4];
		void* output_arr[4];
		for (size_t j = 0; j < 4; ++j)
		{
			key_arr[j] = &keys[i + j];
			iv_arr[j] = &ivs[i + j];
			output_arr[j] = output + (i + j) * num_bytes;
		}

		hash_state_x4 hasher;
		hash_init_x4(op, &hasher);
		hash_update_x4(&hasher, key_arr, sizeof(keys[i]));
		hash_update_x4(&hasher, iv_arr, sizeof(ivs[i]));
		hash_update_x4_1_byte(&hasher, 0);
		hash_final_x4(&hasher, output_arr, num_bytes);
	}

	for (; i < num_keys; ++i)
	{
		hash_state hasher;
		hash_init(op, &hasher);
		hash_update(&hasher, &keys[i], sizeof(keys[i]));
		hash_update(&hasher, &ivs[i], sizeof(ivs[i]));
		hash_update_byte(&hasher, 0);
		hash_final(&hasher, output + i * num_bytes, num_bytes);
	}
}

#endif
