#include "sym/aes.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static unsigned nibble(char c) { return c >= 'a' ? (unsigned)(c-'a'+10) : (unsigned)(c-'0'); }
static void decode(uint8_t *out, const char *hex, size_t n) { for (size_t i=0;i<n;++i) out[i]=(uint8_t)((nibble(hex[2*i])<<4)|nibble(hex[2*i+1])); }
int main(void) {
    pqc_aes192_ctx ctx, saved;
    uint8_t key[24], in[128], out[128], expected[128];
    for (unsigned i=0;i<24;++i) key[i]=(uint8_t)i;
    decode(in,"00112233445566778899aabbccddeeff",16);
    decode(expected,"dda97ca4864cdfe06eaf70a0ec0d7191",16);
    if (pqc_aes192_init(&ctx,key) || pqc_aes192_ecb(&ctx,out,in,1) || memcmp(out,expected,16)) return 1;
    /* NIST SP800-38A F.1.3 ECB-AES192.Encrypt, all four blocks. */
    decode(key,"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",24);
    decode(in,"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",64);
    decode(expected,"bd334f1d6e45f25ff712a214571fa5cc974104846d0ad3ad7734ecb3ecee4eefef7afd2270e2e60adce0ba2face6444e9a4b41ba738d6c72fb16691603c18e0e",64);
    memcpy(in+64,in,64); memcpy(expected+64,expected,64);
    if (pqc_aes192_init(&ctx,key)) return 2;
    saved=ctx;
    for (size_t n=0;n<=8;++n) {
        memset(out,0xa5,sizeof(out));
        if (pqc_aes192_ecb(&ctx,out,in,n) || memcmp(out,expected,n*16)) return 3;
        for (size_t j=n*16;j<sizeof(out);++j) if(out[j]!=0xa5) return 4;
        memcpy(out,in,sizeof(in));
        if(pqc_aes192_ecb(&ctx,out,out,n)||memcmp(out,expected,n*16))return 5;
        if(memcmp(&ctx,&saved,sizeof(ctx)))return 6;
    }
    memset(out,0xa5,sizeof(out));
    if(pqc_aes192_init(NULL,key)==0 || pqc_aes192_init(&ctx,NULL)==0 || memcmp(&ctx,&saved,sizeof(ctx)))return 7;
    if(pqc_aes192_ecb(NULL,out,in,1)==0 || pqc_aes192_ecb(&ctx,NULL,in,1)==0 || pqc_aes192_ecb(&ctx,out,NULL,1)==0 || pqc_aes192_ecb(&ctx,out,in,SIZE_MAX/16+1)==0)return 8;
    for(size_t j=0;j<sizeof(out);++j)if(out[j]!=0xa5)return 9;
    if(pqc_aes192_ecb(&ctx,NULL,NULL,0))return 10;
    pqc_aes192_clear(&ctx);pqc_aes192_clear(NULL);
    for(size_t j=0;j<sizeof(ctx);++j)if(((uint8_t*)&ctx)[j])return 11;
    puts("AES192 FIPS/SP800-38A, 0..8 blocks, exact alias, contracts and clearing passed");
    return 0;
}
