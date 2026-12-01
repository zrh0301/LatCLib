#include "internal.h"
#include "ngcc/auxfunc.h"
#include "ngcc/rng.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_viper_xof(uint8_t *out,size_t n,const uint8_t *in,size_t m,unsigned variant)
{
    uint8_t input[750];if(m>736||(variant!=128&&variant!=256))return -1;
    memcpy(input,variant==128?"Viper-shake128":"Viper-shake256",14);memcpy(input+14,in,m);
    int rc=pseudoXOF((unsigned long long)n*8,input,(unsigned long long)(m+14)*8,out);
    pqc_secure_clear(input,sizeof input);return rc?-1:0;
}
int pqc_viper_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func callback,void *ctx)
{
    if(!pk||!sk||pn!=608||sn!=1424)return -1;
    uint8_t rho[32],seed[32],p[608],s[1424];pqc_ngcc_rng rng;int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,rho,32);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,seed,32);
    if(!rc)rc=pqc_viper_pke_keypair(p,s,rho,seed);
    if(!rc){memcpy(s+768,p,608);rc=pqc_viper_xof(s+1376,32,p,608,128);}
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,s+1408,16);
    if(!rc){memcpy(pk,p,608);memcpy(sk,s,1424);}else{pqc_secure_clear(pk,608);pqc_secure_clear(sk,1424);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(rho,sizeof rho);pqc_secure_clear(seed,sizeof seed);pqc_secure_clear(p,sizeof p);pqc_secure_clear(s,sizeof s);return rc?-1:0;
}
int pqc_viper_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func callback,void *ctx)
{
    if(!ct||!ss||!pk||cn!=736||zn!=16||pn!=608)return -1;
    uint8_t m[16],mh[16],buf[48],kr[32],omega[48],c[736],out[16];pqc_ngcc_rng rng;int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,m,16);
    if(!rc)rc=pqc_viper_xof(mh,16,m,16,128);
    if(!rc){memcpy(buf,mh,16);rc=pqc_viper_xof(buf+16,32,pk,608,128);}
    if(!rc)rc=pqc_viper_xof(kr,32,buf,48,128);
    if(!rc){memcpy(omega,kr+16,16);rc=pqc_viper_xof(omega+16,32,kr,16,128);}
    if(!rc)rc=pqc_viper_pke_enc(c,pk,mh,omega);
    if(!rc){memcpy(buf,kr,16);rc=pqc_viper_xof(buf+16,32,c,736,128);}
    if(!rc)rc=pqc_viper_xof(out,16,buf,48,128);
    if(!rc){memcpy(ct,c,736);memcpy(ss,out,16);}else{pqc_secure_clear(ct,736);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(m,sizeof m);pqc_secure_clear(mh,sizeof mh);pqc_secure_clear(buf,sizeof buf);pqc_secure_clear(kr,sizeof kr);pqc_secure_clear(omega,sizeof omega);pqc_secure_clear(c,sizeof c);pqc_secure_clear(out,sizeof out);return rc?-1:0;
}
int pqc_viper_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||zn!=16||cn!=736||sn!=1424)return -1;
    uint8_t m[16],buf[48],kr[32],omega[48],expected[736],out[16];int rc=pqc_viper_pke_dec(m,sk,ct);
    if(!rc){memcpy(buf,m,16);memcpy(buf+16,sk+1376,32);rc=pqc_viper_xof(kr,32,buf,48,128);}
    if(!rc){memcpy(omega,kr+16,16);rc=pqc_viper_xof(omega+16,32,kr,16,128);}
    if(!rc)rc=pqc_viper_pke_enc(expected,sk+768,m,omega);
    if(!rc){memcpy(buf,sk+1408,16);pqc_ct_select(buf,kr,16,(uint8_t)pqc_ct_equal(ct,expected,736));rc=pqc_viper_xof(buf+16,32,ct,736,128);}
    if(!rc)rc=pqc_viper_xof(out,16,buf,48,128);
    if(!rc)memcpy(ss,out,16);else pqc_secure_clear(ss,16);
    pqc_secure_clear(m,sizeof m);pqc_secure_clear(buf,sizeof buf);pqc_secure_clear(kr,sizeof kr);pqc_secure_clear(omega,sizeof omega);pqc_secure_clear(expected,sizeof expected);pqc_secure_clear(out,sizeof out);return rc?-1:0;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_viper_keypair_with_rng(pk,608,sk,1424,NULL,NULL);}
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk){return pqc_viper_encaps_with_rng(ct,736,ss,16,pk,608,NULL,NULL);}
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk){return pqc_viper_decaps_checked(ss,16,ct,736,sk,1424);}
const pqc_kem *pqc_ngcc_viper_algorithm(void)
{static const pqc_kem a={"MAMBA-Viper-128",608,1424,736,16,keypair,encaps,decaps};return &a;}
