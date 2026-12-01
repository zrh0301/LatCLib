#include "internal.h"
#include "ngcc/rng.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
static void encode(uint8_t out[3287],const pqc_qube_ciphertext *ct)
{pqc_qube_store(out,ct->u,1639);pqc_qube_store(out+1639,ct->v,1632);memcpy(out+3271,ct->salt,16);}
static void decode(pqc_qube_ciphertext *ct,const uint8_t in[3287])
{pqc_qube_load(ct->u,in,1639,205);pqc_qube_load(ct->v,in+1639,1632,204);memcpy(ct->salt,in+3271,16);}
int pqc_qube_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func callback,void *ctx)
{
    if(!pk||!sk||pn!=3294||sn!=3326)return -1;
    pqc_ngcc_rng rng;uint8_t rho[16],rho_k[16],p[3294],s[3326];int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,rho,16);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,rho_k,16);
    if(!rc)rc=pqc_qube_pke_keypair(p,s,rho);
    if(!rc){memcpy(s+16,p,3294);memcpy(s+3310,rho_k,16);memcpy(pk,p,3294);memcpy(sk,s,3326);}else{pqc_secure_clear(pk,3294);pqc_secure_clear(sk,3326);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(rho,sizeof rho);pqc_secure_clear(rho_k,sizeof rho_k);pqc_secure_clear(p,sizeof p);pqc_secure_clear(s,sizeof s);return rc?-1:0;
}
int pqc_qube_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func callback,void *ctx)
{
    if(!ct||!ss||!pk||cn!=3287||zn!=16||pn!=3294)return -1;
    pqc_ngcc_rng rng;uint8_t m[16],hpk[16],kt[32],out[3287];pqc_qube_ciphertext c;int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,m,16);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,c.salt,16);
    if(!rc)rc=pqc_qube_hash(hpk,16,2,pk,3294,NULL,0,NULL,0);
    if(!rc)rc=pqc_qube_hash(kt,32,3,m,16,c.salt,16,hpk,16);
    if(!rc)rc=pqc_qube_pke_enc(&c,pk,m,kt+16);
    if(!rc){encode(out,&c);memcpy(ct,out,3287);memcpy(ss,kt,16);}else{pqc_secure_clear(ct,3287);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(m,sizeof m);pqc_secure_clear(hpk,sizeof hpk);pqc_secure_clear(kt,sizeof kt);pqc_secure_clear(out,sizeof out);pqc_secure_clear(&c,sizeof c);return rc?-1:0;
}
int pqc_qube_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||zn!=16||cn!=3287||sn!=3326)return -1;
    uint8_t m[16],hpk[16],kt[32],fallback[16],expected[3287];pqc_qube_ciphertext c,reencrypted;decode(&c,ct);
    int rc=pqc_qube_pke_dec(m,sk,&c);
    if(!rc)rc=pqc_qube_hash(hpk,16,2,sk+16,3294,NULL,0,NULL,0);
    if(!rc)rc=pqc_qube_hash(kt,32,3,m,16,c.salt,16,hpk,16);
    if(!rc)rc=pqc_qube_pke_enc(&reencrypted,sk+16,m,kt+16);
    if(!rc)rc=pqc_qube_hash(fallback,16,4,sk+3310,16,ct,3287,hpk,16);
    if(!rc){memcpy(reencrypted.salt,c.salt,16);encode(expected,&reencrypted);pqc_ct_select(fallback,kt,16,(uint8_t)pqc_ct_equal(ct,expected,3287));memcpy(ss,fallback,16);}else pqc_secure_clear(ss,16);
    pqc_secure_clear(m,sizeof m);pqc_secure_clear(hpk,sizeof hpk);pqc_secure_clear(kt,sizeof kt);pqc_secure_clear(fallback,sizeof fallback);pqc_secure_clear(expected,sizeof expected);pqc_secure_clear(&c,sizeof c);pqc_secure_clear(&reencrypted,sizeof reencrypted);return rc?-1:0;
}
static int keypair(uint8_t *p,uint8_t *s){return pqc_qube_keypair_with_rng(p,3294,s,3326,NULL,NULL);}
static int encaps(uint8_t *c,uint8_t *k,const uint8_t *p){return pqc_qube_encaps_with_rng(c,3287,k,16,p,3294,NULL,NULL);}
static int decaps(uint8_t *k,const uint8_t *c,const uint8_t *s){return pqc_qube_decaps_checked(k,16,c,3287,s,3326);}
const pqc_kem *pqc_ngcc_qube_algorithm(void)
{static const pqc_kem a={"QUBE-128-reference",3294,3326,3287,16,keypair,encaps,decaps};return &a;}
