/* Mixed radix ring transform adapted from pinned OAEP-NTRU-648 reference.
 * All stages normalize to centered residues; inverse scaling and cubic factor
 * order are retained. Protocol sampling and encoding remain in the module. */
#include "poly/ring7129.h"
#include "util/secure_clear.h"
#define red pqc_q7129_center
#define mont pqc_q7129_montgomery_reduce
static int16_t mul(int16_t a,int16_t b){return red(mont((int32_t)a*b));}
const int16_t pqc_q7129_zetas[216] = {
	 1375, 
	  661,-3144, -246, -953, 
	
	 3144, 2794, 3168, 3240, 376, 3104, 2709, -376, 3504, -237, 1280, -2709, 

	  728, 3454,  749, 2861,  -782,   806, -1000, -1363, -2076, -2806, -1579, -2764,
	-2475, 2489, -674, 1556, -2304, -2513, -1297, -2032, -2861, -2711, -1001,  1579, 
	 2311, 1000, -1217,  45,  -517, -1602,  2639,   604,  1800, -2967,   -32,  2304, 
	 
	   81,-1149,  3321,-2172,   740,  1770, -2510, -1312,  -330,   982, -2456, -2599, 
	-2074, 3237, -3022,  870,  -966,  2699,  1733,  -190, -2243, -2053, -1264,  2638, 
	 3227,  371,   365,    6,  -240,   582,   342,  -471, -2957, -3428,   657,  1415, 
	  758, 1332, -3186,-2611,   490,  -594, -1084, -1058, -3494, -2577,  2975, -2588, 
	 1566,  313,   845,-1158,  1970, -2995, 
	  
	  1025, 2342,  2038,  2268,  409,  2519, 2447,  -163,   747, -3154,  896, -2991, 
	  149, -1027, -3307,  2752,  497,  -530, 1070, -3221, -2602, -2273, -926,  1635, 
	  1676, 1174,  -218, -1380, 2248, -1074, 1598, -1688, -1569,  1872, -794,   775, 
	  -184, -1651, 1181,  -634, 1818, -3469,  547, -1108, -3547,  3094,  866,  -488, 
	  1974, 2374,  623,   1066,  538,  1689, -1836, -139,  1468,  2515, -1379, 2847, 
	  2654,  671, -932,   3143, 2041,  2973,  2472, 1040,  -351, -3530, -1482, 2522, 
	  3248, -1232, 1010,   343, 1096,  -667,   136, 3345, -1990,  2511,   311, 3473, 
	   521,  1020, 1438,  2111,  446,  1091,  992, -1667, -3091, -3259, -415, -2082, 
	   168, 2574, -2874,   253, -3390,-2321, -516, -1769, -1809,  -509,  452, -1260, 1357
};
void pqc_q7129_ntt(int16_t out[648],const int16_t in[648])
{
    for(unsigned i=0;i<648;++i)out[i]=red(in[i]);
    int k=1;int16_t zeta=pqc_q7129_zetas[k++];
    for(unsigned i=0;i<324;++i){int16_t a=out[i],b=out[i+324],t=mul(zeta,b);out[i]=red(a+t);out[i+324]=red(a+b-t);}
    for(unsigned step=108;step>=12;step/=3)for(unsigned start=0;start<648;start+=3*step){
        int16_t z1=pqc_q7129_zetas[k++],z2=pqc_q7129_zetas[k++];
        for(unsigned i=start;i<start+step;++i){int16_t a=out[i],t1=mul(z1,out[i+step]),t2=mul(z2,out[i+2*step]),t3=mul(-714,red(t1-t2));out[i]=red(a+t1+t2);out[i+step]=red(a-t2+t3);out[i+2*step]=red(a-t1-t3);}}
    for(unsigned step=6;step>=3;step/=2)for(unsigned start=0;start<648;start+=2*step){
        zeta=pqc_q7129_zetas[k++];for(unsigned i=start;i<start+step;++i){int16_t a=out[i],t=mul(zeta,out[i+step]);out[i]=red(a+t);out[i+step]=red(a-t);}}
}
static void inverse(int16_t out[648],const int16_t in[648],int16_t scale1,int16_t scale2)
{
    for(unsigned i=0;i<648;++i)out[i]=red(in[i]);
    int k=215;
    for(unsigned step=3;step<=6;step*=2)for(unsigned start=0;start<648;start+=2*step){
        int16_t z=pqc_q7129_zetas[k--];for(unsigned i=start;i<start+step;++i){int16_t a=out[i],b=out[i+step];out[i]=red(a+b);out[i+step]=mul(z,red(b-a));}}
    for(unsigned step=12;step<=108;step*=3)for(unsigned start=0;start<648;start+=3*step){
        int16_t z2=pqc_q7129_zetas[k--],z1=pqc_q7129_zetas[k--];
        for(unsigned i=start;i<start+step;++i){int16_t a=out[i],b=out[i+step],c=out[i+2*step],t=mul(-714,red(b-a));out[i]=red(a+b+c);out[i+step]=mul(z1,red(c-a+t));out[i+2*step]=mul(z2,red(c-b-t));}}
    for(unsigned i=0;i<324;++i){int16_t a=out[i],b=out[i+324],t1=red(a+b),t2=mul(2394,red(a-b));out[i]=mul(scale1,red(t1-t2));out[i+324]=mul(scale2,t2);}
}
void pqc_q7129_invntt_mont(int16_t out[648],const int16_t in[648]){inverse(out,in,2383,-2363);}
void pqc_q7129_invntt(int16_t out[648],const int16_t in[648]){inverse(out,in,-2601,1927);}
void pqc_q7129_basemul(int16_t out[3],const int16_t x[3],const int16_t y[3],int16_t zeta)
{
    int16_t a[3],b[3],t[3];for(unsigned i=0;i<3;++i){a[i]=red(x[i]);b[i]=red(y[i]);}zeta=red(zeta);
    int16_t c0=mont((int32_t)a[1]*b[2]+(int32_t)a[2]*b[1]),c1=mont((int32_t)a[2]*b[2]);
    t[0]=red(mont((int32_t)c0*zeta+(int32_t)a[0]*b[0]));
    t[1]=red(mont((int32_t)c1*zeta+(int32_t)a[0]*b[1]+(int32_t)a[1]*b[0]));
    t[2]=red(mont((int32_t)a[2]*b[0]+(int32_t)a[1]*b[1]+(int32_t)a[0]*b[2]));
    for(unsigned i=0;i<3;++i)out[i]=t[i];
    pqc_secure_clear(a,sizeof a);pqc_secure_clear(b,sizeof b);pqc_secure_clear(t,sizeof t);
}
static int16_t inverse_r2(int16_t a)
{
    /* Start with ordinary1 and Montgomery-encoded a; returns a^-1 then
     * multiply byR^2. Exponent bits are public. */
    int16_t base=mul(red(a),1440),result=1;
    for(unsigned e=7127;e;e>>=1){if(e&1)result=mul(result,base);base=mul(base,base);}
    return mul(result,5267); /* R^3 modq */
}
int pqc_q7129_baseinv(int16_t out[3],const int16_t x[3],int16_t zeta)
{
    int16_t a[3],r[3];for(unsigned i=0;i<3;++i)a[i]=red(x[i]);zeta=red(zeta);
    int16_t t0=mont((int32_t)a[1]*a[1]-3*(int32_t)a[0]*a[2]);
    int16_t t4=mul(a[2],zeta),t1=mul(t4,t4),t2=mul(t0,a[1]),t3=mul(a[0],a[0]);
    t3=red(mont((int32_t)t1*a[2]+(int32_t)t3*a[0]+(int32_t)t2*zeta));
    if(!t3){pqc_secure_clear(a,sizeof a);return 1;}
    t3=inverse_r2(t3);t0=mont((int32_t)a[1]*a[1]-(int32_t)a[0]*a[2]);t2=mul(t4,t3);t1=mul(a[0],t3);
    r[0]=red(mont(-(int32_t)a[1]*t2+(int32_t)a[0]*t1));r[1]=red(mont((int32_t)a[2]*t2-(int32_t)a[1]*t1));r[2]=mul(t0,t3);
    for(unsigned i=0;i<3;++i)out[i]=r[i];
    pqc_secure_clear(a,sizeof a);pqc_secure_clear(r,sizeof r);return 0;
}
