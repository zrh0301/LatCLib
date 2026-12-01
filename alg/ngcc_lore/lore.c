/* Lore-L1 SM3; reference provenance and compatibility notes in pke.c. */
#include "internal.h"
#include "ngcc/auxfunc.h"
#include "ngcc/rng.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_lore_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func rng,void *ctx)
{
    if(!pk||!sk||pn!=610||sn!=2108)return -1;
    uint8_t coins[64],p[610],s[2108];pqc_ngcc_rng r;
    int rc=pqc_ngcc_rng_init(&r,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&r,coins,64);
    if(!rc)rc=pqc_lore_pke_keypair(p,s,coins);
    if(!rc){memcpy(s+1434,p,610);rc=sm3hash(256,p,610*8,s+2044);}
    if(!rc){memcpy(s+2076,coins+32,32);memcpy(pk,p,610);memcpy(sk,s,2108);}
    else{memset(pk,0,610);pqc_secure_clear(sk,2108);}
    pqc_ngcc_rng_clear(&r);pqc_secure_clear(coins,sizeof(coins));pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc?-1:0;
}
int pqc_lore_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func rng,void *ctx)
{
    if(!ct||!ss||!pk||cn!=706||zn!=32||pn!=610)return -1;
    uint8_t msg[16],buf[64],kr[64],c[706],out[32];pqc_ngcc_rng r;
    int rc=pqc_ngcc_rng_init(&r,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&r,msg,16);
    if(!rc)rc=sm3hash(256,msg,16*8,buf);
    if(!rc)rc=sm3hash(256,pk,610*8,buf+32);
    if(!rc)rc=pseudoXOF(512,buf,64*8,kr);
    if(!rc)rc=pqc_lore_pke_enc(c,msg,pk,kr+32);
    if(!rc)rc=sm3hash(256,c,706*8,kr+32);
    if(!rc)rc=pseudoXOF(256,kr,64*8,out);
    if(!rc){memcpy(ct,c,706);memcpy(ss,out,32);}else{memset(ct,0,706);pqc_secure_clear(ss,32);}
    pqc_ngcc_rng_clear(&r);pqc_secure_clear(msg,sizeof(msg));pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(c,sizeof(c));pqc_secure_clear(out,sizeof(out));return rc?-1:0;
}
int pqc_lore_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||zn!=32||cn!=706||sn!=2108)return -1;
    uint8_t msg[16],buf[64],kr[64],expected[706],out[32];
    int rc=pqc_lore_pke_dec(msg,ct,sk);
    if(!rc)rc=sm3hash(256,msg,16*8,buf);
    if(!rc){memcpy(buf+32,sk+2044,32);rc=pseudoXOF(512,buf,64*8,kr);}
    if(!rc)rc=pqc_lore_pke_enc(expected,msg,sk+1434,kr+32);
    if(!rc){pqc_ct_select(kr,sk+2076,32,(uint8_t)(1^pqc_ct_equal(ct,expected,706)));rc=sm3hash(256,ct,706*8,kr+32);}
    if(!rc)rc=pseudoXOF(256,kr,64*8,out);
    if(!rc)memcpy(ss,out,32);else pqc_secure_clear(ss,32);
    pqc_secure_clear(msg,sizeof(msg));pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(expected,sizeof(expected));pqc_secure_clear(out,sizeof(out));return rc?-1:0;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_lore_keypair_with_rng(pk,610,sk,2108,NULL,NULL);}
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk){return pqc_lore_encaps_with_rng(ct,706,ss,32,pk,610,NULL,NULL);}
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk){return pqc_lore_decaps_checked(ss,32,ct,706,sk,2108);}
const pqc_kem *pqc_ngcc_lore_algorithm(void)
{static const pqc_kem a={"Lore-L1-SM3",610,2108,706,32,keypair,encaps,decaps};return &a;}
