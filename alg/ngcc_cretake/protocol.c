/* CreTAKE-K2K-PLAC512Star, compact two-key construction and corrected hash
 * lengths. Specification Figures 3 and 9. Original honest independent-key
 * model only; no principal-name or copied-certificate binding is added. */
#include "internal.h"
#include "ngcc/auxfunc.h"
#include "ngcc/xof.h"
#include "util/secure_clear.h"
#include <string.h>
static int temporary(uint8_t *pk,uint8_t *sk,const uint8_t *r,const uint8_t *own)
{
    uint8_t input[64+PQC_CRETAKE_SK],seed[64];int rc=-1;
    memcpy(input,r,64);memcpy(input+64,own,PQC_CRETAKE_SK);
    if(pseudohash(512,input,sizeof input*8,seed))goto cleanup;
    rc=pqc_plac_keygen_temporary(pk,sk,seed);
cleanup:pqc_secure_clear(input,sizeof input);pqc_secure_clear(seed,sizeof seed);return rc;
}
static int derive(uint8_t *key,const uint8_t *tpk,const uint8_t *pka,const uint8_t *pkb,
                  const uint8_t *ci,const uint8_t *cj,const uint8_t *ki,const uint8_t *kj)
{
    uint8_t input[16092];size_t n=0;pqc_ngcc_xof x;int rc;
#define ADD(p,len) do{memcpy(input+n,(p),(len));n+=(len);}while(0)
    ADD(pka,PQC_CRETAKE_PK);ADD(pkb,PQC_CRETAKE_PK);ADD(tpk,PQC_CRETAKE_PK);
    ADD(ci,PQC_CRETAKE_M2);ADD(cj,PQC_PLAC_C);ADD(ki,64);ADD(kj,64);
#undef ADD
    rc=pqc_ngcc_xof_init(&x,input,n);if(!rc)rc=pqc_ngcc_xof_bytes(&x,key,128);
    pqc_ngcc_xof_clear(&x);pqc_secure_clear(input,sizeof input);return rc;
}
int pqc_cretake_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func cb,void *ctx)
{
    uint8_t p[PQC_CRETAKE_PK],s[PQC_CRETAKE_SK];pqc_ngcc_rng rng={0};int rc=-1;
    if(!pk||!sk||pn!=sizeof p||sn!=sizeof s)return -1;
    if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_plac_keygen(p,s,&rng))goto cleanup;
    memcpy(pk,p,sizeof p);memcpy(sk,s,sizeof s);rc=0;
cleanup:pqc_ngcc_rng_clear(&rng);pqc_secure_clear(s,sizeof s);pqc_secure_clear(p,sizeof p);return rc;
}
int pqc_cretake_pass1(uint8_t *m1,uint8_t *state,const uint8_t *sk,const uint8_t *peer,pqc_ngcc_rng *rng)
{
    uint8_t ts[PQC_PLAC_TSK];int rc=-1;
    if(pqc_ngcc_rng_bytes(rng,state,64)||temporary(m1,ts,state,sk)||pqc_plac_enc(m1+PQC_CRETAKE_PK,state+64,peer,rng))goto cleanup;
    memcpy(state+128,m1+PQC_CRETAKE_PK,PQC_PLAC_C);rc=0;
cleanup:pqc_secure_clear(ts,sizeof ts);return rc;
}
int pqc_cretake_pass2(uint8_t *m2,uint8_t *key,const uint8_t *sk,const uint8_t *peer,const uint8_t *m1,pqc_ngcc_rng *rng)
{
    uint8_t ki[64],kj[64];int rc=-1;
    if(!pqc_plac_public_canonical(m1)||pqc_plac_enc2(m2,ki,peer,m1,rng)||pqc_plac_dec(kj,m1+PQC_CRETAKE_PK,sk))goto cleanup;
    rc=derive(key,m1,peer,sk+PQC_PLAC_TSK,m2,m1+PQC_CRETAKE_PK,ki,kj);
cleanup:pqc_secure_clear(ki,sizeof ki);pqc_secure_clear(kj,sizeof kj);return rc;
}
int pqc_cretake_derive(uint8_t *key,const uint8_t *sk,const uint8_t *peer,const uint8_t *m2,const uint8_t *state)
{
    uint8_t tp[PQC_CRETAKE_PK],ts[PQC_PLAC_TSK],ki[64];int rc=-1;
    if(temporary(tp,ts,state,sk)||pqc_plac_dec2(ki,m2,sk,ts,tp))goto cleanup;
    rc=derive(key,tp,sk+PQC_PLAC_TSK,peer,m2,state+128,ki,state+64);
cleanup:pqc_secure_clear(ts,sizeof ts);pqc_secure_clear(ki,sizeof ki);pqc_secure_clear(tp,sizeof tp);return rc;
}
