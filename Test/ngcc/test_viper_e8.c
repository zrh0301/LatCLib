/* Frozen fingerprint from the independently compiled submitted E8 codec. */
#include "../../alg/ngcc_viper/internal.h"
#include "test_kat_digest.h"
int main(void)
{
    uint8_t m[16],decoded[16],packed[512]; uint16_t c[256];
    pqc_test_sha256_t hash; char digest[65];pqc_test_sha256_init(&hash);
    for(unsigned label=0;label<256;++label){
        memset(m,label,16);pqc_viper_e8_encode(c,m);
        for(unsigned i=0;i<256;++i){packed[2*i]=(uint8_t)c[i];packed[2*i+1]=(uint8_t)(c[i]>>8);}
        pqc_test_sha256_update(&hash,packed,sizeof packed);
        pqc_viper_e8_decode(decoded,c);if(memcmp(decoded,m,16))return 1;
    }
    uint32_t state=83;
    for(unsigned trial=0;trial<8192;++trial){
        for(unsigned i=0;i<256;++i){state=state*1664525u+1013904223u;c[i]=(uint16_t)(state>>16);}
        pqc_viper_e8_decode(decoded,c);pqc_test_sha256_update(&hash,decoded,16);
        unsigned label=pqc_viper_e8_coeffs_to_label(c);packed[0]=(uint8_t)label;packed[1]=(uint8_t)(label>>8);pqc_test_sha256_update(&hash,packed,2);
    }
    pqc_test_sha256_final(&hash,digest);if(strcmp(digest,"4aabb7c43b0d1dfb3c47df609fcf7632e25ce446836595ceca36025aa2da783f"))return 1;puts("Viper E8: all 256 labels and 131072 decoded blocks match frozen original fingerprint");return 0;
}
