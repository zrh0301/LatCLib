/* q257 transform; twiddles from Lore's frozen NGCC reference, commit
 * 12facd9ffd2909f546b04cef427d425f5d615043 / kem-19. */
#include "poly/ring257.h"
#include "poly/fp16.h"
#include "util/secure_clear.h"
#include <string.h>
static const fp16_ctx field={257,65281,127,1};
static const int16_t zetas[128]={
       1,   -16,    64,     4,    -8,   128,     2,   -32,
    -121,  -120,   -34,    30,   -60,   -68,    15,    17,
      81,   -11,    44,    67,   123,    88,   -95,   -22,
     -35,    46,    73,   117,    23,  -111,   -70,    92,
       9,   113,    62,    36,   -72,   124,    18,   -31,
     -61,   -52,   -49,    13,   -26,   -98,  -122,  -104,
     -42,   -99,  -118,    89,    79,    21,   -84,    59,
     -58,  -100,  -114,    25,   -50,    29,  -116,    57,
       3,   -48,   -65,    12,   -24,   127,     6,   -96,
    -106,  -103,  -102,    90,    77,    53,    45,    51,
     -14,   -33,  -125,   -56,   112,     7,   -28,   -66,
    -105,  -119,   -38,    94,    69,   -76,    47,    19,
      27,    82,   -71,   108,    41,   115,    54,   -93,
      74,   101,   110,    39,   -78,   -37,  -109,   -55,
    -126,   -40,   -97,    10,   -20,    63,     5,   -80,
      83,   -43,   -85,    75,   107,    87,   -91,   -86,
};
static int16_t center(int32_t x)
{
    x %= 257; x += (x >> 31)&257;
    return (int16_t)(x-(257&~((x-129)>>31)));
}
static int16_t mul(int16_t a,int16_t b)
{ return center(fp16_montgomery_reduce((int32_t)a*b,&field)); }
void pqc_q257_ntt512(int16_t a[512])
{
    for(unsigned i=0;i<512;++i)a[i]=center(a[i]);
    unsigned k=1;
    for(unsigned len=256;len>=4;len>>=1)
        for(unsigned start=0;start<512;start+=2*len){
            int16_t z=zetas[k++];
            for(unsigned j=start;j<start+len;++j){
                int16_t t=mul(z,a[j+len]),x=a[j];
                a[j]=center(x+t);a[j+len]=center(x-t);
            }
        }
}
void pqc_q257_invntt512(int16_t a[512])
{
    for(unsigned i=0;i<512;++i)a[i]=center(a[i]);
    unsigned k=127;
    for(unsigned len=4;len<=256;len<<=1)
        for(unsigned start=0;start<512;start+=2*len){
            int16_t z=zetas[k--];
            for(unsigned j=start;j<start+len;++j){
                int16_t x=a[j],y=a[j+len];
                a[j]=center(x+y);a[j+len]=mul(z,center(y-x));
            }
        }
    for(unsigned i=0;i<512;++i)a[i]=mul(a[i],-2);
}
void pqc_q257_mul512(int16_t out[512],const int16_t a[512],const int16_t b[512])
{
    for(unsigned lane=0;lane<128;++lane){
        int16_t x[4],y[4];int32_t c[7]={0};
        for(unsigned j=0;j<4;++j){x[j]=center(a[4*lane+j]);y[j]=center(b[4*lane+j]);}
        for(unsigned j=0;j<4;++j)for(unsigned k=0;k<4;++k)c[j+k]+=(int32_t)x[j]*y[k];
        int16_t z=zetas[64+lane/2];if(lane&1)z=(int16_t)-z;
        for(unsigned j=0;j<4;++j)out[4*lane+j]=center(c[j]+(j<3?(int32_t)center(c[j+4])*z:0));
    }
}
int pqc_q257_inverse512(int16_t out[512],const int16_t a[512])
{
    int16_t inverse[512];unsigned failed=0;
    for(unsigned lane=0;lane<128;++lane){
        int16_t x[4];
        for(unsigned j=0;j<4;++j)x[j]=center(a[4*lane+j]);
        int16_t z=zetas[64+lane/2];if(lane&1)z=(int16_t)-z;
        int16_t c0=center(mul(x[0],x[0])+mul(z,center(mul(x[2],x[2])-2*mul(x[1],x[3]))));
        int16_t c2=center(2*mul(x[0],x[2])-mul(x[1],x[1])-mul(z,mul(x[3],x[3])));
        int16_t det=center(mul(c0,c0)-mul(z,mul(c2,c2)));
        int16_t id=1;
        /* det^(257-2); the exponent is fixed and all its bits are one. */
        for(unsigned bit=0;bit<8;++bit)id=mul(mul(id,id),det);
        failed|=(unsigned)(det==0);
        inverse[4*lane]=mul(center(mul(x[0],c0)-mul(z,mul(x[2],c2))),id);
        inverse[4*lane+1]=mul(center(-mul(x[1],c0)+mul(z,mul(x[3],c2))),id);
        inverse[4*lane+2]=mul(center(mul(x[2],c0)-mul(x[0],c2)),id);
        inverse[4*lane+3]=mul(center(-mul(x[3],c0)+mul(x[1],c2)),id);
        pqc_secure_clear(x,sizeof(x));
    }
    if(!failed)memcpy(out,inverse,sizeof(inverse));
    pqc_secure_clear(inverse,sizeof(inverse));
    return failed!=0;
}
