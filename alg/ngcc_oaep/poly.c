#include "internal.h"
#include "poly/poly16.h"
#include "util/secure_clear.h"
#include <string.h>
static unsigned coefficient(unsigned bit)
{
    if(bit<512){unsigned v=bit%256;return (bit/256)*256+16*(v%16)+2*(v/32)+(v%32)/16;}
    if(bit<640){unsigned v=bit-512;return 512+8*(v%16)+2*(v/32)+(v%32)/16;}
    return bit;
}
void pqc_oaep_encode(uint8_t out[1053],const int16_t in[648])
{
    int16_t canonical[648];for(unsigned i=0;i<648;++i){int16_t x=pqc_q7129_center(in[i]);canonical[i]=(int16_t)(x+((x>>15)&7129));}
    fp16_poly_encode(out,canonical,648,13);pqc_secure_clear(canonical,sizeof canonical);
}
int pqc_oaep_decode(int16_t out[648],const uint8_t in[1053])
{
    int16_t decoded[648];unsigned bad=0;fp16_poly_decode(decoded,in,648,13);
    for(unsigned i=0;i<648;++i)bad|=(unsigned)(decoded[i]>=7129);
    if(!bad)memcpy(out,decoded,sizeof decoded);
    pqc_secure_clear(decoded,sizeof decoded);return bad?-1:0;
}
void pqc_oaep_sample(int16_t out[648],const uint8_t bytes[162])
{
    uint8_t interleaved[162]={0};int16_t sampled[648];
    for(unsigned i=0;i<648;++i){unsigned a=(bytes[i/8]>>(i%8))&1U,b=(bytes[81+i/8]>>(i%8))&1U;interleaved[i/4]|=(uint8_t)((a|(b<<1))<<(2*(i%4)));}
    fp16_poly_cbd_contiguous(sampled,648,interleaved,1);
    for(unsigned i=0;i<648;++i)out[coefficient(i)]=sampled[i];
    pqc_secure_clear(interleaved,sizeof interleaved);pqc_secure_clear(sampled,sizeof sampled);
}
unsigned pqc_oaep_sotp_check(const int16_t in[648],const uint8_t mask[162])
{
    unsigned bad=0;for(unsigned i=0;i<648;++i){int32_t x=(int32_t)in[coefficient(i)]+(int32_t)((mask[81+i/8]>>(i%8))&1U);bad|=(unsigned)((uint32_t)x>1);}
    return bad;
}
void pqc_oaep_short(uint8_t out[162],const int16_t in[648])
{
    int16_t plus_one[648];for(unsigned i=0;i<648;++i)plus_one[i]=(int16_t)(in[i]+1);
    fp16_poly_encode(out,plus_one,648,2);pqc_secure_clear(plus_one,sizeof plus_one);
}
int pqc_oaep_inverse(int16_t out[648],const int16_t in[648])
{
    int16_t inverse[648];unsigned failed=0;
    for(unsigned i=0;i<216;++i){int16_t z=pqc_q7129_zetas[108+i/2];if(i%2)z=(int16_t)-z;failed|=(unsigned)pqc_q7129_baseinv(inverse+3*i,in+3*i,z);}
    if(!failed)memcpy(out,inverse,sizeof inverse);
    pqc_secure_clear(inverse,sizeof inverse);return failed?-1:0;
}
void pqc_oaep_multiply(int16_t out[648],const int16_t a[648],const int16_t b[648])
{for(unsigned i=0;i<216;++i){int16_t z=pqc_q7129_zetas[108+i/2];if(i%2)z=(int16_t)-z;pqc_q7129_basemul(out+3*i,a+3*i,b+3*i,z);}}
