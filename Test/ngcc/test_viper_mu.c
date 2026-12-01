/* Contract: public dither mu is recomputed from the deterministic FO coins.
 * All messages/coins here are locally generated and all buffers exact-sized. */
#include "../../alg/ngcc_viper/internal.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Viper mu line %d\n",__LINE__);return 1;}}while(0)
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{return get_random_number(ctx,out,(unsigned long long)n*8);}
int main(void)
{
    uint8_t seed[64]={23},pk[608],sk[1424],m[16],buf[48],kr[32],omega[48],ct[736],good[16],fallback[16],got[16];DRNG_ctx rng;
    CHECK(!init_random_number(&rng,seed,64));CHECK(!pqc_viper_keypair_with_rng(pk,608,sk,1424,random_bytes,&rng));
    for(unsigned trial=0;trial<32;++trial){
        CHECK(!random_bytes(&rng,m,16));memcpy(buf,m,16);CHECK(!pqc_viper_xof(buf+16,32,pk,608,128));CHECK(!pqc_viper_xof(kr,32,buf,48,128));
        memcpy(omega,kr+16,16);CHECK(!pqc_viper_xof(omega+16,32,kr,16,128));
        CHECK(!pqc_viper_pke_enc(ct,pk,m,omega));CHECK(!pqc_viper_decaps_checked(got,16,ct,736,sk,1424));
        memcpy(buf,kr,16);CHECK(!pqc_viper_xof(buf+16,32,ct,736,128));CHECK(!pqc_viper_xof(good,16,buf,48,128));CHECK(!memcmp(got,good,16));
        omega[16+trial]^=1;CHECK(!pqc_viper_pke_enc(ct,pk,m,omega));
        CHECK(!pqc_viper_decaps_checked(got,16,ct,736,sk,1424));
        memcpy(buf,kr,16);CHECK(!pqc_viper_xof(buf+16,32,ct,736,128));CHECK(!pqc_viper_xof(good,16,buf,48,128));
        memcpy(buf,sk+1408,16);CHECK(!pqc_viper_xof(fallback,16,buf,48,128));
        CHECK(!memcmp(got,fallback,16));CHECK(memcmp(got,good,16));
    }
    puts("MAMBA-Viper-128: 32 inconsistent mu fields select exact implicit rejection");return 0;
}
