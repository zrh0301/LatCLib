/* COMPASS-KEM-128; source, compatibility and notice in pke.c. */
#include "internal.h"
#include "ngcc/auxfunc.h"
#include "ngcc/rng.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_compass_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func rng,void *ctx)
{
    if(!pk||!sk||pn!=672||sn!=1504)return -1;
    uint8_t coins[64],p[672],s[1504];pqc_ngcc_rng r;
    int rc=pqc_ngcc_rng_init(&r,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&r,coins,64);
    if(!rc)rc=pqc_compass_pke_keypair(p,s,coins);
    if(!rc){memcpy(s+768,p,672);rc=sm3hash(256,p,672*8,s+1440);}
    if(!rc){memcpy(s+1472,coins+32,32);memcpy(pk,p,672);memcpy(sk,s,1504);}
    else{memset(pk,0,672);pqc_secure_clear(sk,1504);}
    pqc_ngcc_rng_clear(&r);pqc_secure_clear(coins,sizeof(coins));pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));
    return rc? -1:0;
}
int pqc_compass_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func rng,void *ctx)
{
    if(!ct||!ss||!pk||cn!=768||zn!=32||pn!=672)return -1;
    uint8_t buf[64],kr[64],c[768];pqc_ngcc_rng r;
    int rc=pqc_ngcc_rng_init(&r,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&r,buf,32);
    if(!rc)rc=sm3hash(256,pk,672*8,buf+32);
    if(!rc)rc=pseudohash(512,buf,64*8,kr);
    if(!rc)rc=pqc_compass_pke_enc(c,buf,pk,kr+32);
    if(!rc){memcpy(ct,c,768);memcpy(ss,kr,32);}
    else{memset(ct,0,768);pqc_secure_clear(ss,32);}
    pqc_ngcc_rng_clear(&r);pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(c,sizeof(c));
    return rc? -1:0;
}
int pqc_compass_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||zn!=32||cn!=768||sn!=1504)return -1;
    uint8_t buf[64],kr[64],expected[768],input[800],fallback[32];
    int rc=pqc_compass_pke_dec(buf,ct,sk);
    if(!rc){memcpy(buf+32,sk+1440,32);rc=pseudohash(512,buf,64*8,kr);}
    if(!rc)rc=pqc_compass_pke_enc(expected,buf,sk+768,kr+32);
    if(!rc){memcpy(input,sk+1472,32);memcpy(input+32,ct,768);rc=pseudoXOF(256,input,800*8,fallback);}
    if(!rc){pqc_ct_select(kr,fallback,32,(uint8_t)(1^pqc_ct_equal(ct,expected,768)));memcpy(ss,kr,32);}
    else pqc_secure_clear(ss,32);
    pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(expected,sizeof(expected));
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(fallback,sizeof(fallback));return rc? -1:0;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_compass_keypair_with_rng(pk,672,sk,1504,NULL,NULL);}
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk){return pqc_compass_encaps_with_rng(ct,768,ss,32,pk,672,NULL,NULL);}
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk){return pqc_compass_decaps_checked(ss,32,ct,768,sk,1504);}
const pqc_kem *pqc_ngcc_compass_algorithm(void)
{
    static const pqc_kem a={"COMPASS-KEM-128",672,1504,768,32,keypair,encaps,decaps};return &a;
}
