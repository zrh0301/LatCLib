/* Compact PolarLAC-512-Star 2KEM, Figure 9 of CreTAKE, pinned source
 * 12facd9ffd2909f546b04cef427d425f5d615043. All hash lengths are bits. */
#include "ngcc/plac512star.h"
#include "ngcc/auxfunc.h"
#include "pke.h"
#include "poly.h"
#include "symmetric.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_plac_twopke_enc(uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*);
void pqc_plac_twopke_dec(uint8_t*,const uint8_t*,const uint8_t*,const uint8_t*);
static unsigned differ(const uint8_t *a,const uint8_t *b,size_t n)
{uint32_t d=0;for(size_t i=0;i<n;++i)d|=a[i]^b[i];return (d|(0u-d))>>31;}
static void select_key(uint8_t *out,const uint8_t *yes,const uint8_t *no,unsigned fail)
{uint8_t m=(uint8_t)(0u-fail);for(unsigned i=0;i<64;++i)out[i]=(uint8_t)((yes[i]&~m)|(no[i]&m));}
static int derive_one(uint8_t out[128],const uint8_t m[64],const uint8_t *pk)
{
    uint8_t input[64+PQC_PLAC_PK];memcpy(input,m,64);memcpy(input+64,pk,PQC_PLAC_PK);
    int rc=bit_xof(1024,input,sizeof input*8,out);pqc_secure_clear(input,sizeof input);return rc;
}
static int derive_two(uint8_t out[192],const uint8_t m[64],const uint8_t *p1,const uint8_t *p2)
{
    uint8_t keys[2*PQC_PLAC_PK],input[128];int rc=-1;
    memcpy(keys,p1,PQC_PLAC_PK);memcpy(keys+PQC_PLAC_PK,p2,PQC_PLAC_PK);memcpy(input,m,64);
    if(pseudohash(512,keys,sizeof keys*8,input+64))goto cleanup;
    rc=bit_xof(1536,input,sizeof input*8,out);
cleanup:pqc_secure_clear(input,sizeof input);return rc;
}
static int rejection(uint8_t out[64],const uint8_t *sk,const uint8_t *ct,size_t n)
{
    uint8_t in[64+PQC_PLAC_C2];memcpy(in,sk+PQC_PLAC_TSK+PQC_PLAC_PK,64);memcpy(in+64,ct,n);
    int rc=bit_xof(512,in,(n+64)*8,out);pqc_secure_clear(in,sizeof in);return rc;
}
int pqc_plac_public_canonical(const uint8_t *pk)
{
    polarlac_polyvec a;uint8_t packed[2458];if(!pk)return 0;
    polyvec_decompress(&a,pk+64);polyvec_compress(packed,&a);
    return !memcmp(packed,pk+64,sizeof packed);
}
int pqc_plac_secret_valid(const uint8_t *sk)
{
    if(!sk)return 0;
    unsigned bad=0;
    for(unsigned i=0;i<2048;++i){int16_t v=(int16_t)((uint16_t)sk[2*i]|((uint16_t)sk[2*i+1]<<8));bad|=(unsigned)(v<=-6152)|(unsigned)(v>=6152);}
    return (int)((bad==0)&(unsigned)pqc_plac_public_canonical(sk+PQC_PLAC_TSK));
}
int pqc_plac_keygen_temporary(uint8_t *pk,uint8_t *sk,const uint8_t seed[64])
{return PKE_KeyGen(pk,sk,seed);}
int pqc_plac_keygen(uint8_t *pk,uint8_t *sk,pqc_ngcc_rng *rng)
{
    uint8_t seed[64];int rc=-1;
    if(pqc_ngcc_rng_bytes(rng,seed,64)||PKE_KeyGen(pk,sk,seed))goto cleanup;
    memcpy(sk+PQC_PLAC_TSK,pk,PQC_PLAC_PK);
    rc=pqc_ngcc_rng_bytes(rng,sk+PQC_PLAC_TSK+PQC_PLAC_PK,64);
cleanup:pqc_secure_clear(seed,sizeof seed);return rc;
}
int pqc_plac_enc(uint8_t *ct,uint8_t *ss,const uint8_t *pk,pqc_ngcc_rng *rng)
{
    uint8_t m[64],g[128];int rc=-1;
    if(pqc_ngcc_rng_bytes(rng,m,64)||derive_one(g,m,pk)||PKE_Encrypt(ct,pk,m,g+64))goto cleanup;
    memcpy(ss,g,64);rc=0;
cleanup:pqc_secure_clear(m,sizeof m);pqc_secure_clear(g,sizeof g);return rc;
}
int pqc_plac_dec(uint8_t *ss,const uint8_t *ct,const uint8_t *sk)
{
    uint8_t m[64],g[128],rej[64],check[PQC_PLAC_C];int rc=-1;
    PKE_Decrypt(m,ct,sk);
    if(derive_one(g,m,sk+PQC_PLAC_TSK)||rejection(rej,sk,ct,PQC_PLAC_C)||PKE_Encrypt(check,sk+PQC_PLAC_TSK,m,g+64))goto cleanup;
    select_key(ss,g,rej,differ(ct,check,sizeof check));rc=0;
cleanup:pqc_secure_clear(m,sizeof m);pqc_secure_clear(g,sizeof g);pqc_secure_clear(rej,sizeof rej);pqc_secure_clear(check,sizeof check);return rc;
}
int pqc_plac_enc2(uint8_t *ct,uint8_t *ss,const uint8_t *p1,const uint8_t *p2,pqc_ngcc_rng *rng)
{
    uint8_t m[64],g[192];int rc=-1;
    if(pqc_ngcc_rng_bytes(rng,m,64)||derive_two(g,m,p1,p2)||pqc_plac_twopke_enc(ct,p1,p2,m,g,g+64))goto cleanup;
    memcpy(ss,g+128,64);rc=0;
cleanup:pqc_secure_clear(m,sizeof m);pqc_secure_clear(g,sizeof g);return rc;
}
int pqc_plac_dec2(uint8_t *ss,const uint8_t *ct,const uint8_t *s1,const uint8_t *s2,const uint8_t *p2)
{
    uint8_t m[64],g[192],rej[64],check[PQC_PLAC_C2];int rc=-1;
    pqc_plac_twopke_dec(m,s1,s2,ct);
    if(derive_two(g,m,s1+PQC_PLAC_TSK,p2)||rejection(rej,s1,ct,PQC_PLAC_C2)||pqc_plac_twopke_enc(check,s1+PQC_PLAC_TSK,p2,m,g,g+64))goto cleanup;
    select_key(ss,g+128,rej,differ(ct,check,sizeof check));rc=0;
cleanup:pqc_secure_clear(m,sizeof m);pqc_secure_clear(g,sizeof g);pqc_secure_clear(rej,sizeof rej);pqc_secure_clear(check,sizeof check);return rc;
}
