#include "internal.h"
#include "ngcc/rng.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_hare_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func callback,void *ctx)
{
    if(!pk||!sk||pn!=2629||sn!=2677)return -1;
    pqc_ngcc_rng rng;pqc_ngcc_xof stream;uint8_t seed[16],split[32],p[2629],s[2677];int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,seed,16);
    if(!rc)rc=pqc_hare_stream_init(&stream,seed);
    if(!rc)rc=pqc_ngcc_xof_bytes(&stream,split,32);
    if(!rc)rc=pqc_hare_pke_keypair(p,s+2629,split);
    if(!rc){memcpy(s,p,2629);memcpy(s+2645,split+16,16);memcpy(s+2661,seed,16);memcpy(pk,p,2629);memcpy(sk,s,2677);}else{pqc_secure_clear(pk,2629);pqc_secure_clear(sk,2677);}
    pqc_ngcc_rng_clear(&rng);pqc_ngcc_xof_clear(&stream);pqc_secure_clear(seed,sizeof seed);pqc_secure_clear(split,sizeof split);pqc_secure_clear(p,sizeof p);pqc_secure_clear(s,sizeof s);return rc?-1:0;
}
int pqc_hare_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func callback,void *ctx)
{
    if(!ct||!ss||!pk||cn!=4688||zn!=16||pn!=2629)return -1;
    pqc_ngcc_rng rng;uint8_t m[16],hpk[16],kt[32],out[4688];ciphertext_kem_t c;memset(&c,0,sizeof c);int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,m,16);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,c.salt,16);
    if(!rc)rc=pqc_hare_hash(hpk,16,0xb2,pk,2629,NULL,0,NULL,0);
    if(!rc)rc=pqc_hare_hash(kt,32,0xb4,hpk,16,m,16,c.salt,16);
    if(!rc)rc=pqc_hare_pke_enc(&c.c_pke,pk,m,kt+16);
    if(!rc){pqc_hare_ct_encode(out,&c);memcpy(ct,out,4688);memcpy(ss,kt,16);}else{pqc_secure_clear(ct,4688);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(m,sizeof m);pqc_secure_clear(hpk,sizeof hpk);pqc_secure_clear(kt,sizeof kt);pqc_secure_clear(out,sizeof out);pqc_secure_clear(&c,sizeof c);return rc?-1:0;
}
int pqc_hare_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||zn!=16||cn!=4688||sn!=2677)return -1;
    uint8_t m[16],hpk[16],kt[32],fallback[16],expected[4688];ciphertext_kem_t c,reencrypted;memset(&reencrypted,0,sizeof reencrypted);pqc_hare_ct_decode(&c,ct);
    int rc=pqc_hare_pke_dec(m,sk+2629,&c.c_pke);
    if(!rc)rc=pqc_hare_hash(hpk,16,0xb2,sk,2629,NULL,0,NULL,0);
    if(!rc)rc=pqc_hare_hash(kt,32,0xb4,hpk,16,m,16,c.salt,16);
    if(!rc)rc=pqc_hare_pke_enc(&reencrypted.c_pke,sk,m,kt+16);
    if(!rc)rc=pqc_hare_hash(fallback,16,0xb5,hpk,16,sk+2645,16,ct,4688);
    if(!rc){memcpy(reencrypted.salt,c.salt,16);pqc_hare_ct_encode(expected,&reencrypted);pqc_ct_select(fallback,kt,16,(uint8_t)pqc_ct_equal(ct,expected,4688));memcpy(ss,fallback,16);}else pqc_secure_clear(ss,16);
    pqc_secure_clear(m,sizeof m);pqc_secure_clear(hpk,sizeof hpk);pqc_secure_clear(kt,sizeof kt);pqc_secure_clear(fallback,sizeof fallback);pqc_secure_clear(expected,sizeof expected);pqc_secure_clear(&c,sizeof c);pqc_secure_clear(&reencrypted,sizeof reencrypted);return rc?-1:0;
}
static int keypair(uint8_t *p,uint8_t *s){return pqc_hare_keypair_with_rng(p,2629,s,2677,NULL,NULL);}
static int encaps(uint8_t *c,uint8_t *k,const uint8_t *p){return pqc_hare_encaps_with_rng(c,4688,k,16,p,2629,NULL,NULL);}
static int decaps(uint8_t *k,const uint8_t *c,const uint8_t *s){return pqc_hare_decaps_checked(k,16,c,4688,s,2677);}
const pqc_kem *pqc_ngcc_hare_algorithm(void)
{static const pqc_kem a={"HARE-128-kr",2629,2677,4688,16,keypair,encaps,decaps};return &a;}
