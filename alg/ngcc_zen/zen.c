/* ZEN128 frozen NGCC submission, ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * Copyright (c) 2026 Yu Zhang. Submission notices remain in reference/.
 * Local RNG, error propagation, bounded retry and masked decoder corrections;
 * the documented DFR proof gap is not resolved by this implementation. */
#include "internal.h"
#include "reference/pke.h"
#include "ngcc/rng.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include "util/ct.h"
#include <string.h>
int pqc_zen_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func cb,void *ctx)
{
    if(!pk||!sk||pklen!=615||sklen!=1303)return -1;
    pqc_ngcc_rng rng;uint8_t seed[64],p[615],s[1303];
    int rc=pqc_ngcc_rng_init(&rng,cb,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,seed,64);
    if(!rc)rc=pqc_zen_pke_keygen_derand(p,s,seed);
    if(!rc){memcpy(s+656,p,615);rc=sm3hash(256,p,615*8,s+1271);}
    /* The submitted format stores the first half of H(pk), followed by z. */
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,s+1287,16);
    if(!rc){memcpy(pk,p,615);memcpy(sk,s,1303);}
    else{memset(pk,0,615);pqc_secure_clear(sk,1303);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(seed,sizeof(seed));
    pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc? -1:0;
}
int pqc_zen_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func cb,void *ctx)
{
    if(!ct||!ss||!pk||ctlen!=512||sslen!=16||pklen!=615)return -1;
    pqc_ngcc_rng rng;uint8_t buf[48],kr[96],c[512];
    int rc=pqc_ngcc_rng_init(&rng,cb,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,buf,16);
    if(!rc)rc=sm3hash(256,pk,615*8,buf+16);
    if(!rc)rc=pseudohash(768,buf,32*8,kr);
    if(!rc)rc=pqc_zen_pke_enc(pk,buf,kr+16,c);
    if(!rc){memcpy(ct,c,512);memcpy(ss,kr,16);}
    else{memset(ct,0,512);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(buf,sizeof(buf));
    pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(c,sizeof(c));return rc? -1:0;
}
int pqc_zen_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen)
{
    if(!ss||!ct||!sk||sslen!=16||ctlen!=512||sklen!=1303)return -1;
    uint8_t buf[32],kr[96],zc[528],expected[512],fallback[32];
    int rc=pqc_zen_pke_dec(sk,ct,buf);
    if(!rc){memcpy(buf+16,sk+1271,16);rc=pseudohash(768,buf,256,kr);}
    if(!rc){memcpy(zc,sk+1287,16);memcpy(zc+16,ct,512);rc=sm3hash(256,zc,528*8,fallback);}
    if(!rc)rc=pqc_zen_pke_enc(sk+656,buf,kr+16,expected);
    if(!rc){pqc_ct_select(kr,fallback,16,(uint8_t)(1^pqc_ct_equal(ct,expected,512)));memcpy(ss,kr,16);}
    else pqc_secure_clear(ss,16);
    pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(zc,sizeof(zc));
    pqc_secure_clear(expected,sizeof(expected));pqc_secure_clear(fallback,sizeof(fallback));return rc? -1:0;
}
static int keypair(uint8_t *p,uint8_t *s){return pqc_zen_keypair_with_rng(p,615,s,1303,NULL,NULL);}
static int encaps(uint8_t *c,uint8_t *s,const uint8_t *p){return pqc_zen_encaps_with_rng(c,512,s,16,p,615,NULL,NULL);}
static int decaps(uint8_t *s,const uint8_t *c,const uint8_t *k){return pqc_zen_decaps_checked(s,16,c,512,k,1303);}
const pqc_kem *pqc_ngcc_zen_algorithm(void){static const pqc_kem a={"ZEN128",615,1303,512,16,keypair,encaps,decaps};return &a;}
