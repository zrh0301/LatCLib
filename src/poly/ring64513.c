/* CTL's auxiliary ring. Roots are R*45056^bitreverse7(i) mod64513,
 * R=2^32. Only the shared fp32 Montgomery reduction is needed. */
#include "poly/ring64513.h"
#include "poly/fp32.h"
static const int32_t roots[128]={
14321,37549,22229,48008,45449,33295,30746,44270,50769,32369,21408,46914,55118,33528,8851,41654,
44478,35380,27527,36366,20143,11361,25252,30820,41567,48474,58272,44960,29104,42082,22935,10681,
16608,19616,30608,23970,62122,49383,19646,21464,7941,26533,36823,19129,10615,9430,56916,53054,
54464,55130,22562,57724,12296,48209,16446,46274,56620,8577,29643,46572,32076,11782,63217,19725,
52463,18832,50012,56584,43011,18731,4127,16186,10623,36786,24985,53252,33186,1160,35803,14941,
33449,29563,58600,5322,58637,35074,2844,48108,30362,21442,17671,9560,18586,9522,54639,40669,
3761,54909,44160,44700,7814,11591,51816,32114,598,44958,16267,47057,34571,59975,15546,835,
49003,57754,22131,35462,35445,16507,59171,54723,33161,12442,46882,62707,60543,36828,56202,63025};
static int32_t center(int64_t x)
{
    x%=64513;x+=(x>>63)&64513;
    return (int32_t)(x-(64513&~((x-32257)>>63)));
}
static int32_t mont(int64_t x)
{ return center(fp32_mont_reduce_raw(x,64513,UINT32_C(940508161))); }
void pqc_q64513_ntt512(int32_t a[512])
{
    for(unsigned i=0;i<512;++i)a[i]=center(a[i]);
    unsigned k=1;
    for(unsigned len=256;len>=4;len>>=1)
        for(unsigned start=0;start<512;start+=2*len){
            int32_t root=roots[k++];
            for(unsigned j=start;j<start+len;++j){
                int32_t x=a[j],v=mont((int64_t)root*a[j+len]);
                a[j]=center(x+v);a[j+len]=center(x-v);
            }
        }
}
void pqc_q64513_invntt512(int32_t a[512])
{
    for(unsigned i=0;i<512;++i)a[i]=center(a[i]);
    unsigned k=127;
    for(unsigned len=4;len<=256;len<<=1)
        for(unsigned start=0;start<512;start+=2*len){
            int32_t root=roots[k--];
            for(unsigned j=start;j<start+len;++j){
                int32_t x=a[j],y=a[j+len];
                a[j]=center(x+y);a[j+len]=mont((int64_t)root*(y-x));
            }
        }
    for(unsigned i=0;i<512;++i)a[i]=mont((int64_t)a[i]*7672);
}
void pqc_q64513_mul512(int32_t out[512],const int32_t a[512],const int32_t b[512])
{
    for(unsigned lane=0;lane<128;++lane){
        int32_t x[4],y[4];int64_t c[7]={0};
        for(unsigned j=0;j<4;++j){x[j]=center(a[4*lane+j]);y[j]=center(b[4*lane+j]);}
        for(unsigned j=0;j<4;++j)for(unsigned k=0;k<4;++k)c[j+k]+=(int64_t)x[j]*y[k];
        int32_t root=roots[64+lane/2];if(lane&1)root=-root;
        for(unsigned j=0;j<4;++j)out[4*lane+j]=center(c[j]+(j<3?mont((int64_t)center(c[j+4])*root):0));
    }
}
