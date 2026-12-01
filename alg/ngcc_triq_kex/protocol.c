/* TriQ-KEX-128's submitted two-flight FSXY transcript. The ID_A/ID_B bytes
 * are fixed protocol role labels, not arbitrary application identity names. */
#include "internal.h"
#include "ngcc/triq128.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>

static const uint8_t ids[8]={'I','D','_','A','I','D','_','B'};
static int labelled_xof(uint8_t *out,size_t n,const char *label,const uint8_t *a,size_t an,const uint8_t *b,size_t bn)
{
    uint8_t input[18480];size_t ln=strlen(label);int rc=-1;
    if(ln+an+bn>sizeof(input))return -1;
    memcpy(input,label,ln);memcpy(input+ln,a,an);memcpy(input+ln+an,b,bn);
    rc=pseudoXOF(n*8,input,(ln+an+bn)*8,out);pqc_secure_clear(input,sizeof(input));return rc?-1:0;
}
static int coins(uint8_t out[48],const uint8_t *sk,pqc_ngcc_rng *rng)
{
    uint8_t r[16],rp[16],left[48],right[48];int rc=-1;
    if(pqc_ngcc_rng_bytes(rng,r,16)||pqc_ngcc_rng_bytes(rng,rp,16))goto cleanup;
    if(labelled_xof(left,48,"TriQ-FSXY-F",sk+2102,16,r,16)||labelled_xof(right,48,"TriQ-FSXY-Fprime",rp,16,sk+2118,16))goto cleanup;
    for(unsigned i=0;i<48;++i)out[i]=left[i]^right[i];
    rc=0;
cleanup:
    pqc_secure_clear(r,sizeof(r));pqc_secure_clear(rp,sizeof(rp));pqc_secure_clear(left,sizeof(left));pqc_secure_clear(right,sizeof(right));return rc;
}
static int derive(uint8_t out[16],const uint8_t *pka,const uint8_t *pkb,const uint8_t *ca,const uint8_t *pt,const uint8_t *cb,const uint8_t *ct,const uint8_t *ka,const uint8_t *kb,const uint8_t *kt)
{
    static const uint8_t salt[16]={0xc7,0x3f,0x36,0x81,0x36,0xa6,0x29,0x30,0xaa,0x72,0x15,0x20,0x0b,0x10,0xf4,0x50};
    uint8_t transcript[18440],prfkey[16],term[16],key[16]={0};size_t off=0;int rc=-1;
#define APPEND(p,n) do {memcpy(transcript+off,(p),(n));off+=(n);}while(0)
    APPEND("TriQ-FSXY-ST",12);APPEND(ids,8);APPEND(pka,2054);APPEND(pkb,2054);
    APPEND(ca,4086);APPEND(pt,2054);APPEND(cb,4086);APPEND(ct,4086);
#undef APPEND
    const uint8_t *keys[3]={ka,kb,kt};
    for(unsigned j=0;j<3;++j) {
        if(labelled_xof(prfkey,16,"TriQ-FSXY-KDF",salt,16,keys[j],16)||labelled_xof(term,16,"TriQ-FSXY-G",prfkey,16,transcript,off))goto cleanup;
        for(unsigned i=0;i<16;++i)key[i]^=term[i];
    }
    memcpy(out,key,16);rc=0;
cleanup:
    pqc_secure_clear(transcript,sizeof(transcript));pqc_secure_clear(prfkey,sizeof(prfkey));
    pqc_secure_clear(term,sizeof(term));pqc_secure_clear(key,sizeof(key));return rc;
}
int pqc_triq_kex_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func cb,void *ctx)
{
    if(!pk||!sk||pn!=2054||sn!=2134)return -1;
    pqc_ngcc_rng rng;uint8_t seed[16],p[2054],s[2134];int rc=-1;
    if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_triq128_rng_expand(&rng,seed,16)||pqc_triq128_keypair_seed(1,p,s,seed))goto cleanup;
    if(pqc_ngcc_rng_bytes(&rng,s+2102,16)||pqc_ngcc_rng_bytes(&rng,s+2118,16))goto cleanup;
    memcpy(pk,p,sizeof(p));memcpy(sk,s,sizeof(s));rc=0;
cleanup:
    if(rc){memset(pk,0,2054);pqc_secure_clear(sk,2134);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(seed,sizeof(seed));pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc;
}
int pqc_triq_kex_pass1(uint8_t *m1,uint8_t *state,const uint8_t *sk,const uint8_t *peer,pqc_ngcc_rng *rng)
{
    uint8_t c[48],seed[16];int rc=-1;
    if(coins(c,sk,rng)||pqc_triq128_encaps_coins(1,m1+8,state+8242,peer,c))goto cleanup;
    if(pqc_ngcc_rng_bytes(rng,seed,16)||pqc_triq128_keypair_seed(1,m1+4094,state+6140,seed))goto cleanup;
    memcpy(m1,ids,8);memcpy(state,m1+8,6140);rc=0;
cleanup:
    pqc_secure_clear(c,sizeof(c));pqc_secure_clear(seed,sizeof(seed));return rc;
}
int pqc_triq_kex_pass2(uint8_t *m2,uint8_t *state,const uint8_t *sk,const uint8_t *peer,const uint8_t *m1,pqc_ngcc_rng *rng)
{
    uint8_t c[48];int rc=-1;
    if(memcmp(m1,ids,8)||!pqc_triq128_public_canonical(m1+4094))return -1;
    if(pqc_triq128_decaps(1,state+8172,m1+8,sk,0)||coins(c,sk,rng)||pqc_triq128_encaps_coins(1,m2+8,state+8188,peer,c))goto cleanup;
    if(pqc_ngcc_rng_bytes(rng,c,48)||pqc_triq128_encaps_coins(1,m2+4094,state+8204,m1+4094,c))goto cleanup;
    memcpy(m2,ids,8);memcpy(state,m2+8,8172);rc=0;
cleanup:
    pqc_secure_clear(c,sizeof(c));return rc;
}
int pqc_triq_kex_derive_a(uint8_t *key,const uint8_t *sk,const uint8_t *peer,const uint8_t *m2,const uint8_t *state)
{
    uint8_t kb[16],kt[16];int rc=-1;
    if(memcmp(m2,ids,8))return -1;
    if(pqc_triq128_decaps(1,kb,m2+8,sk,0)||pqc_triq128_decaps(1,kt,m2+4094,state+6140,1))goto cleanup;
    rc=derive(key,sk,peer,state,state+4086,m2+8,m2+4094,state+8242,kb,kt);
cleanup:
    pqc_secure_clear(kb,sizeof(kb));pqc_secure_clear(kt,sizeof(kt));return rc;
}
int pqc_triq_kex_derive_b(uint8_t *key,const uint8_t *sk,const uint8_t *peer,const uint8_t *m1,const uint8_t *state)
{
    if(memcmp(m1,ids,8))return -1;
    return derive(key,peer,sk,m1+8,m1+4094,state,state+4086,state+8172,state+8188,state+8204);
}
