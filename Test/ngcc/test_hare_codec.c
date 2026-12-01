#include "../../alg/ngcc_hare/code.h"
#include "../../alg/ngcc_hare/reed_solomon.h"
#include "../../alg/ngcc_hare/compression.h"
#include "../../alg/ngcc_hare/parameters.h"
#include "test_kat_digest.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"HARE codec line %d\n",__LINE__);return 1;}}while(0)
static uint32_t state=471;
static uint8_t next(void){state=state*1664525u+1013904223u;return (uint8_t)(state>>24);}
static void words_hash(pqc_test_sha256_t *h,const uint64_t *p,size_t n)
{uint8_t bytes[8];for(size_t i=0;i<n;++i){for(unsigned j=0;j<8;++j)bytes[j]=(uint8_t)(p[i]>>(j*8));pqc_test_sha256_update(h,bytes,8);}}
int main(void)
{
    pqc_test_sha256_t hash;char digest[65];pqc_test_sha256_init(&hash);
    uint8_t m[16],got[16],errors[32];uint64_t full[327],rs[4],compressed[257],tail[1],again[257],again_tail[1],restored[327];
    for(unsigned trial=0;trial<64;++trial){
        for(unsigned i=0;i<16;++i)m[i]=next();
        memset(full,0,sizeof full);code_encode(full,m);code_decode(got,full);CHECK(!memcmp(m,got,16));words_hash(&hash,full,320);
        for(unsigned erasures=0;erasures<=16;++erasures)for(unsigned wrong=0;2*wrong+erasures<=16;++wrong){
            reed_solomon_encode(rs,m);memset(errors,0,32);uint8_t *r=(uint8_t *)rs;
            for(unsigned i=0;i<erasures+wrong;++i){unsigned pos=(7*i+trial)%32;r[pos]^=(uint8_t)(1+(next()%255));if(i<erasures)errors[pos]=1;}
            reed_solomon_decode(got,rs,errors);CHECK(!memcmp(m,got,16));pqc_test_sha256_update(&hash,got,16);
        }
    }
    for(unsigned trial=0;trial<32;++trial){
        for(unsigned i=0;i<327;++i){full[i]=0;for(unsigned j=0;j<8;++j)full[i]|=(uint64_t)next()<<(j*8);}
        ciphertext_compress(compressed,tail,full);ciphertext_decompress(restored,compressed,tail);ciphertext_compress(again,again_tail,restored);
        CHECK(!memcmp(compressed,again,sizeof compressed));CHECK(tail[0]==again_tail[0]);words_hash(&hash,compressed,257);words_hash(&hash,tail,1);words_hash(&hash,restored,327);
    }
    pqc_test_sha256_final(&hash,digest);if(strcmp(digest,"ed576f4aa38edb3ebbaa8b908f650e6e927c75d0c73c6fe395779f6e7e13c647"))return 1;puts("HARE codec: frozen original fingerprint, 5184 RS correction boundaries and 32 KR projections match");return 0;
}
