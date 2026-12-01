#ifndef AES_H
#define AES_H
#include "util.h"
#include "block.h"
#include "sym/aes.h"
#include "util/secure_clear.h"
#include <assert.h>
#define AES_PREFERRED_WIDTH_SHIFT 3
#define AES_PREFERRED_WIDTH (1 << AES_PREFERRED_WIDTH_SHIFT)
typedef struct { pqc_aes192_ctx schedule; block128 iv; } aes_round_keys;
static inline block128 aes_counter(block128 iv, uint32_t count) {
    uint8_t bytes[16]; memcpy(bytes, &iv, 16);
    uint32_t carry = count;
    for (int i = 15; i >= 0; --i) {
        const uint32_t sum = (uint32_t)bytes[i] + (carry & 255u);
        bytes[i] = (uint8_t)sum; carry = (carry >> 8) + (sum >> 8);
    }
    memcpy(&iv, bytes, 16); return iv;
}
static inline void aes_ctr(const aes_round_keys *aeses, size_t keys,
                           uint32_t blocks, uint32_t counter, block128 *out) {
    assert(blocks >= 1 && blocks <= 3);
    for (size_t i=0;i<keys;++i) {
        block128 input[3];
        for (uint32_t j=0;j<blocks;++j) input[j]=aes_counter(aeses[i].iv,counter+j);
        /* Fixed non-null objects and blocks <=3 satisfy the shared API contract. */
        const int rc=pqc_aes192_ecb(&aeses[i].schedule,(uint8_t*)(out+i*blocks),(const uint8_t*)input,blocks);
        assert(rc==0); (void)rc; pqc_secure_clear(input,sizeof(input));
    }
}
static inline void aes_keygen_ctr(aes_round_keys *aeses, const block_secpar *keys,
        const block128 *ivs,size_t n,uint32_t blocks,uint32_t counter,block128 *out) {
    for (size_t i=0;i<n;++i) {
        const int rc=pqc_aes192_init(&aeses[i].schedule,(const uint8_t*)&keys[i]);
        assert(rc==0); (void)rc; aeses[i].iv=ivs[i];
    }
    aes_ctr(aeses,n,blocks,counter,out);
}
#endif
