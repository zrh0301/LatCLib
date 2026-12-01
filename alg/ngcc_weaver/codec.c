#include "internal.h"
#include "code/bch_t2.h"
#include "poly/poly16.h"
#include "util/secure_clear.h"
#include <string.h>
static const fp16_ctx field={3329,62209,9,1353};
int pqc_weaver_encode(int16_t out[128],const uint8_t msg[16])
{
    uint8_t high[16],low[4];int rc=-1;memcpy(high,msg,14);memcpy(low,msg+14,2);
    if(pqc_bch_t2_encode(high+14,high,14,7)||pqc_bch_t2_encode(low+2,low,2,5))goto cleanup;
    for(unsigned i=0;i<128;++i)out[i]=(int16_t)(1664*((high[i/8]>>(7-(i&7)))&1));
    for(unsigned i=0;i<32;++i)for(unsigned copy=0;copy<4;++copy)out[i+32*copy]+=(int16_t)(832*((low[i/8]>>(7-(i&7)))&1));
    rc=0;
cleanup:
    pqc_secure_clear(high,sizeof(high));pqc_secure_clear(low,sizeof(low));return rc;
}
int pqc_weaver_decode(uint8_t msg[16],const int16_t input[128])
{
    int16_t w[128];uint8_t high[16]={0},low[4]={0},clean[4],decoded[16];int rc=-1;
    memcpy(w,input,sizeof(w));fp16_poly_barrett(w,128,&field);fp16_poly_caddq(w,128,&field);
    for(unsigned i=0;i<32;++i){
        unsigned distance=0;
        for(unsigned copy=0;copy<4;++copy){
            int d=w[i+32*copy]%1664-832;int mask=-(int)((uint32_t)d>>31);distance+=(unsigned)((d^mask)-mask);
        }
        low[i/8]|=(uint8_t)((distance<1664)<<(7-(i&7)));
    }
    int lower=pqc_bch_t2_decode(clean,low,2,5);if(lower<0)goto cleanup;
    if(pqc_bch_t2_encode(clean+2,clean,2,5))goto cleanup;
    for(unsigned i=0;i<128;++i){
        int x=w[i]-832*((clean[(i%32)/8]>>(7-(i&7)))&1);
        x+=3329*(x<0);unsigned bit=(((unsigned)x*2+1664)/3329)&1;
        high[i/8]|=(uint8_t)(bit<<(7-(i&7)));
    }
    int upper=pqc_bch_t2_decode(decoded,high,14,7);if(upper<0)goto cleanup;
    memcpy(decoded+14,clean,2);memcpy(msg,decoded,16);rc=lower|upper;
cleanup:
    pqc_secure_clear(w,sizeof(w));pqc_secure_clear(high,sizeof(high));pqc_secure_clear(low,sizeof(low));
    pqc_secure_clear(clean,sizeof(clean));pqc_secure_clear(decoded,sizeof(decoded));return rc;
}
