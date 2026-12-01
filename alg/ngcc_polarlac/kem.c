/* Independent kem-30 reference profile, pinned at
 * 12facd9ffd2909f546b04cef427d425f5d615043. The unchanged PLAC512Star backend
 * supplies the single-KEM construction; no CreTAKE transcript fields apply. */
#include "internal.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_polarlac_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func cb,void *ctx)
{
    if(!pk||!sk||pn!=PQC_PLAC_PK||sn!=PQC_PLAC_SK)return -1;
    uint8_t p[PQC_PLAC_PK],s[PQC_PLAC_SK];pqc_ngcc_rng rng={0};int rc=-1;
    if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_plac_keygen(p,s,&rng))goto cleanup;
    memcpy(pk,p,sizeof p);memcpy(sk,s,sizeof s);rc=0;
cleanup:
    if(rc){pqc_secure_clear(pk,pn);pqc_secure_clear(sk,sn);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(p,sizeof p);pqc_secure_clear(s,sizeof s);return rc;
}
int pqc_polarlac_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t kn,const uint8_t *pk,size_t pn,pqc_rng_func cb,void *ctx)
{
    if(!ct||!ss||!pk||cn!=PQC_PLAC_C||kn!=PQC_PLAC_SS||pn!=PQC_PLAC_PK)return -1;
    uint8_t c[PQC_PLAC_C],key[PQC_PLAC_SS];pqc_ngcc_rng rng={0};int rc=-1;
    if(!pqc_plac_public_canonical(pk)||pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_plac_enc(c,key,pk,&rng))goto cleanup;
    memcpy(ct,c,sizeof c);memcpy(ss,key,sizeof key);rc=0;
cleanup:
    if(rc){pqc_secure_clear(ct,cn);pqc_secure_clear(ss,kn);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(c,sizeof c);pqc_secure_clear(key,sizeof key);return rc;
}
int pqc_polarlac_decaps_checked(uint8_t *ss,size_t kn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||kn!=PQC_PLAC_SS||cn!=PQC_PLAC_C||sn!=PQC_PLAC_SK)return -1;
    uint8_t key[PQC_PLAC_SS];int rc=-1;
    if(!pqc_plac_secret_valid(sk)||pqc_plac_dec(key,ct,sk))goto cleanup;
    memcpy(ss,key,sizeof key);rc=0;
cleanup:
    if(rc)pqc_secure_clear(ss,kn);
    pqc_secure_clear(key,sizeof key);return rc;
}
static int keypair(uint8_t *p,uint8_t *s){return pqc_polarlac_keypair_with_rng(p,PQC_PLAC_PK,s,PQC_PLAC_SK,NULL,NULL);}
static int encaps(uint8_t *c,uint8_t *k,const uint8_t *p){return pqc_polarlac_encaps_with_rng(c,PQC_PLAC_C,k,PQC_PLAC_SS,p,PQC_PLAC_PK,NULL,NULL);}
static int decaps(uint8_t *k,const uint8_t *c,const uint8_t *s){return pqc_polarlac_decaps_checked(k,PQC_PLAC_SS,c,PQC_PLAC_C,s,PQC_PLAC_SK);}
const pqc_kem *pqc_ngcc_polarlac_algorithm(void)
{
    static const pqc_kem descriptor={"POLARLAC-512-Star-fixed",PQC_PLAC_PK,PQC_PLAC_SK,PQC_PLAC_C,PQC_PLAC_SS,keypair,encaps,decaps};return &descriptor;
}
