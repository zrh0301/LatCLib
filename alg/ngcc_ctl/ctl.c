/* CTL-257-512. Reference source mapping and changes are recorded externally
 * with the pinned NGCC archive. Only the long secret-key format is exposed. */
#include "internal.h"
#include "reference/ctl.h"
#include "reference/inner.h"
#include "ngcc/rng.h"
#include "ngcc/auxfunc.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
typedef pqc_ctl_ref_257_512_private_key private_key;
typedef pqc_ctl_ref_257_512_public_key public_key;
typedef pqc_ctl_ref_257_512_ciphertext ciphertext;
static int expand(uint8_t *out,size_t n,const uint8_t *seed,size_t sn,uint32_t label)
{
    uint8_t input[48]={0};
    if(sn>32)return -1;
    enc64le(input,label);memcpy(input+16,seed,sn);
    int rc=pseudoXOF((unsigned long long)n*8,input,(unsigned long long)(16+sn)*8,out);
    pqc_secure_clear(input,sizeof(input));return rc?-1:0;
}
static int hash_m(uint8_t out[16],const uint8_t s[64])
{
    uint8_t input[72]={0};memcpy(input+8,s,64);
    int rc=pseudoXOF(128,input,sizeof(input)*8,out);
    pqc_secure_clear(input,sizeof(input));return rc?-1:0;
}
static int keygen_core(private_key *sk,const uint8_t seed[32],uint32_t *tmp)
{
    prng_context rng;int rc=-1;prng_init(&rng,seed,32,0);
    for(unsigned attempt=0;!rng.failed&&attempt<4096;++attempt){
        prng_get_bytes(&rng,sk->seed,32);if(rng.failed)break;
        int sample=pqc_ctl_ref_keygen_make_fg(sk->f,sk->g,sk->h,257,9,sk->seed,32,tmp);
        if(sample<0)break;
        if(!sample)continue;
        if(!pqc_ctl_ref_keygen_solve_FG(sk->F,sk->G,sk->f,sk->g,257,9,tmp))continue;
        if(!pqc_ctl_ref_keygen_compute_w(sk->w,sk->f,sk->g,sk->F,sk->G,257,9,tmp))continue;
        rc=expand(sk->rr,32,sk->seed,32,UINT32_C(0x72090101));break;
    }
    pqc_secure_clear(&rng,sizeof(rng));return rc;
}
int pqc_ctl_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func callback,void *ctx)
{
    if(!pk||!sk||pn!=521||sn!=2953)return -1;
    private_key secret;public_key public;uint64_t tmp[1540];uint8_t seed[32];pqc_ngcc_rng rng;
    int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,seed,32);
    if(!rc)rc=keygen_core(&secret,seed,(uint32_t *)tmp);
    if(!rc){
        memcpy(public.h,secret.h,sizeof(public.h));
        if(pqc_ctl_ref_257_512_encode_public_key(pk,pn,&public)!=pn||
           pqc_ctl_ref_257_512_encode_private_key(sk,sn,&secret,0)!=sn)rc=-1;
    }
    if(rc){pqc_secure_clear(pk,pn);pqc_secure_clear(sk,sn);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(&secret,sizeof(secret));pqc_secure_clear(&public,sizeof(public));
    pqc_secure_clear(tmp,sizeof(tmp));pqc_secure_clear(seed,sizeof(seed));return rc?-1:0;
}
int pqc_ctl_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func callback,void *ctx)
{
    if(!ct||!ss||!pk||cn!=473||zn!=16||pn!=521)return -1;
    public_key public;ciphertext cipher;uint64_t tmp[260];uint8_t seed[64],s[64],out[16];pqc_ngcc_rng rng;
    int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc&&pqc_ctl_ref_257_512_decode_public_key(&public,pk,pn)!=pn)rc=-1;
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,seed,64);
    if(!rc)rc=expand(s,64,seed,16,UINT32_C(0x73090101));
    if(!rc&&!pqc_ctl_ref_encrypt_257(cipher.c,s,public.h,9,(uint32_t *)tmp))rc=-1;
    if(!rc)rc=hash_m(cipher.c2,s);
    if(!rc){for(unsigned i=0;i<16;++i)cipher.c2[i]^=seed[i];rc=expand(out,16,seed,16,UINT32_C(0x67090101));}
    if(!rc&&pqc_ctl_ref_257_512_encode_ciphertext(ct,cn,&cipher)!=cn)rc=-1;
    if(!rc)memcpy(ss,out,16);else{pqc_secure_clear(ct,cn);pqc_secure_clear(ss,zn);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(&public,sizeof(public));pqc_secure_clear(&cipher,sizeof(cipher));
    pqc_secure_clear(tmp,sizeof(tmp));pqc_secure_clear(seed,sizeof(seed));pqc_secure_clear(s,sizeof(s));pqc_secure_clear(out,sizeof(out));return rc?-1:0;
}
int pqc_ctl_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||zn!=16||cn!=473||sn!=2953)return -1;
    private_key secret;ciphertext cipher;uint64_t tmp[1540];int8_t expected[512];
    uint8_t s[64],s2[64],m[16],alt[16],fallback[568],out[16];int rc=0;
    if(sk[0]!=CTL_257_512_TAG_PRIVKEY_LONG||
       pqc_ctl_ref_257_512_decode_private_key(&secret,sk,sn,tmp,sizeof(tmp))!=sn||
       pqc_ctl_ref_257_512_decode_ciphertext(&cipher,ct,cn)!=cn)rc=-1;
    if(!rc){pqc_ctl_ref_decrypt_257(s,cipher.c,secret.f,secret.g,secret.F,secret.G,secret.w,9,(uint32_t *)tmp);rc=hash_m(m,s);}
    if(!rc){for(unsigned i=0;i<16;++i)m[i]^=cipher.c2[i];rc=expand(s2,64,m,16,UINT32_C(0x73090101));}
    if(!rc){
        unsigned valid=pqc_ctl_ref_encrypt_257(expected,s2,secret.h,9,(uint32_t *)tmp);
        valid&=pqc_ct_equal(s,s2,64);valid&=pqc_ct_equal((uint8_t *)cipher.c,(uint8_t *)expected,512);
        enc64le(fallback,UINT32_C(0x62090101));memcpy(fallback+8,secret.rr,32);
        memcpy(fallback+40,cipher.c,512);memcpy(fallback+552,cipher.c2,16);
        rc=pseudoXOF(128,fallback,sizeof(fallback)*8,alt);
        if(!rc){pqc_ct_select(m,alt,16,(uint8_t)(1^valid));rc=expand(out,16,m,16,(valid+UINT32_C(0x66))*UINT32_C(0x1000000)+UINT32_C(0x90101));}
    }
    if(!rc)memcpy(ss,out,16);else pqc_secure_clear(ss,16);
    pqc_secure_clear(&secret,sizeof(secret));pqc_secure_clear(&cipher,sizeof(cipher));pqc_secure_clear(tmp,sizeof(tmp));pqc_secure_clear(expected,sizeof(expected));
    pqc_secure_clear(s,sizeof(s));pqc_secure_clear(s2,sizeof(s2));pqc_secure_clear(m,sizeof(m));pqc_secure_clear(alt,sizeof(alt));pqc_secure_clear(fallback,sizeof(fallback));pqc_secure_clear(out,sizeof(out));return rc?-1:0;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_ctl_keypair_with_rng(pk,521,sk,2953,NULL,NULL);}
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk){return pqc_ctl_encaps_with_rng(ct,473,ss,16,pk,521,NULL,NULL);}
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk){return pqc_ctl_decaps_checked(ss,16,ct,473,sk,2953);}
const pqc_kem *pqc_ngcc_ctl_algorithm(void)
{ static const pqc_kem a={"CTL-257-512",521,2953,473,16,keypair,encaps,decaps};return &a; }
