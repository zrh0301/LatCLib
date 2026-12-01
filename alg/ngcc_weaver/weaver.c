#include "internal.h"
#include "ngcc/auxfunc.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_weaver_keypair_with_rng(uint8_t*pk,size_t pklen,uint8_t*sk,size_t sklen,pqc_rng_func rng,void*ctx)
{
    if(!pk||!sk||pklen!=752||sklen!=1776)return -1;
    uint8_t coins[64],p[752],s[1776];pqc_ngcc_rng random;int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,coins,64);
    if(!rc)rc=pqc_weaver_pke_keypair(p,s,coins);
    if(!rc){memcpy(s+960,p,752);rc=sm3hash(256,p,752*8,s+1712);}
    if(!rc){memcpy(s+1744,coins+32,32);memcpy(pk,p,752);memcpy(sk,s,1776);}
    else{memset(pk,0,752);pqc_secure_clear(sk,1776);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(coins,sizeof(coins));pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc?-1:0;
}
int pqc_weaver_encaps_with_rng(uint8_t*ct,size_t ctlen,uint8_t*ss,size_t sslen,const uint8_t*pk,size_t pklen,pqc_rng_func rng,void*ctx)
{
    if(!ct||!ss||!pk||ctlen!=816||sslen!=16||pklen!=752)return -1;
    uint8_t input[48],kr[48],c[816];pqc_ngcc_rng random;int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,input,16);
    if(!rc)rc=sm3hash(256,pk,752*8,input+16);
    if(!rc)rc=pqc_weaver_xof(kr,48,input,48);
    if(!rc)rc=pqc_weaver_pke_enc(c,input,pk,kr+16);
    if(!rc){memcpy(ct,c,816);memcpy(ss,kr,16);}else{memset(ct,0,816);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(input,sizeof(input));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(c,sizeof(c));return rc?-1:0;
}
int pqc_weaver_decaps_checked(uint8_t*ss,size_t sslen,const uint8_t*ct,size_t ctlen,const uint8_t*sk,size_t sklen)
{
    if(!ss||!ct||!sk||sslen!=16||ctlen!=816||sklen!=1776)return -1;
    uint8_t input[48],kr[48],expected[816],fallback_input[848],fallback[16];int rc=-1;
    int decode=pqc_weaver_pke_dec(input,ct,sk);if(decode<0)goto cleanup;
    memcpy(input+16,sk+1712,32);
    if(pqc_weaver_xof(kr,48,input,48)||pqc_weaver_pke_enc(expected,input,sk+960,kr+16))goto cleanup;
    memcpy(fallback_input,sk+1744,32);memcpy(fallback_input+32,ct,816);
    if(pqc_weaver_xof(fallback,16,fallback_input,848))goto cleanup;
    uint8_t reject=(uint8_t)((decode!=0)|(1-pqc_ct_equal(ct,expected,816)));
    pqc_ct_select(kr,fallback,16,reject);memcpy(ss,kr,16);rc=0;
cleanup:
    if(rc)pqc_secure_clear(ss,16);
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(expected,sizeof(expected));
    pqc_secure_clear(fallback_input,sizeof(fallback_input));pqc_secure_clear(fallback,sizeof(fallback));return rc;
}
static int keypair(uint8_t*p,uint8_t*s){return pqc_weaver_keypair_with_rng(p,752,s,1776,NULL,NULL);}
static int encaps(uint8_t*c,uint8_t*s,const uint8_t*p){return pqc_weaver_encaps_with_rng(c,816,s,16,p,752,NULL,NULL);}
static int decaps(uint8_t*s,const uint8_t*c,const uint8_t*k){return pqc_weaver_decaps_checked(s,16,c,816,k,1776);}
const pqc_kem*pqc_ngcc_weaver_algorithm(void)
{static const pqc_kem a={"WeaverKEM-128-fixed",752,1776,816,16,keypair,encaps,decaps};return &a;}
