/* OAEP-NTRU-648 with canonical input parsing and normalized explicit rejection.
 * Honest encodings match the submitted plus-error reference construction. */
#include "internal.h"
#include "poly/poly16.h"
#include "ngcc/rng.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
static int sample_invertible(int16_t poly[648],int16_t inverse[648],int add_one,pqc_ngcc_rng *rng)
{
    uint8_t bytes[162];int rc=-1;
    for(unsigned attempt=0;attempt<256;++attempt){
        rc=pqc_ngcc_rng_bytes(rng,bytes,162);if(rc)break;
        pqc_oaep_sample(poly,bytes);for(unsigned i=0;i<648;++i)poly[i]*=3;poly[0]+=(int16_t)add_one;
        pqc_q7129_ntt(poly,poly);rc=pqc_oaep_inverse(inverse,poly);if(!rc)break;
    }
    pqc_secure_clear(bytes,sizeof bytes);return rc;
}
int pqc_oaep_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func callback,void *ctx)
{
    if(!pk||!sk||pn!=1053||sn!=2138)return -1;
    int16_t f[648],finv[648],g[648],ginv[648],h[648],hinv[648];uint8_t p[1053],s[2138];pqc_ngcc_rng rng;
    int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=sample_invertible(f,finv,1,&rng);
    if(!rc)rc=sample_invertible(g,ginv,0,&rng);
    /* Both inverses are already available: h=R*g/f and hinv=R*f/g.
     * Reuse ginv instead of repeating216 cubic inversions of h. */
    if(!rc){pqc_oaep_multiply(h,g,finv);pqc_oaep_multiply(hinv,f,ginv);}
    if(!rc){pqc_oaep_encode(p,h);pqc_oaep_encode(s,f);pqc_oaep_encode(s+1053,hinv);rc=pqc_oaep_hash(s+2106,32,0,p,1053);}
    if(!rc){memcpy(pk,p,1053);memcpy(sk,s,2138);}else{pqc_secure_clear(pk,1053);pqc_secure_clear(sk,2138);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(f,sizeof f);pqc_secure_clear(finv,sizeof finv);pqc_secure_clear(g,sizeof g);pqc_secure_clear(ginv,sizeof ginv);pqc_secure_clear(h,sizeof h);pqc_secure_clear(hinv,sizeof hinv);pqc_secure_clear(p,sizeof p);pqc_secure_clear(s,sizeof s);return rc?-1:0;
}
int pqc_oaep_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func callback,void *ctx)
{
    if(!ct||!ss||!pk||cn!=1085||zn!=32||pn!=1053)return -1;
    int16_t h[648],s[648],t[648],c[648];uint8_t random[162],input[356],sigma[64],out[1085];pqc_ngcc_rng rng;
    int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=pqc_oaep_decode(h,pk);
    if(!rc)rc=pqc_ngcc_rng_bytes(&rng,random,162);
    if(!rc){pqc_oaep_sample(t,random);pqc_oaep_short(input+194,t);rc=pqc_oaep_hash(random,162,1,input+194,162);}
    if(!rc){pqc_oaep_sample(s,random);pqc_oaep_short(input+32,s);rc=pqc_oaep_hash(input,32,0,pk,1053);}
    if(!rc){pqc_q7129_ntt(s,s);pqc_q7129_ntt(t,t);pqc_oaep_multiply(c,h,s);fp16_poly_add(c,c,t,648);pqc_oaep_encode(out,c);rc=pqc_oaep_hash(sigma,64,5,input,356);}
    if(!rc){memcpy(out+1053,sigma,32);memcpy(ct,out,1085);memcpy(ss,sigma+32,32);}else{pqc_secure_clear(ct,1085);pqc_secure_clear(ss,32);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(h,sizeof h);pqc_secure_clear(s,sizeof s);pqc_secure_clear(t,sizeof t);pqc_secure_clear(c,sizeof c);pqc_secure_clear(random,sizeof random);pqc_secure_clear(input,sizeof input);pqc_secure_clear(sigma,sizeof sigma);pqc_secure_clear(out,sizeof out);return rc?-1:0;
}
int pqc_oaep_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||zn!=32||cn!=1085||sn!=2138)return -1;
    int16_t c[648],f[648],hinv[648],s[648],t[648],temp[648];uint8_t mask[162],input[356],sigma[64];unsigned bad=0;
    int rc=pqc_oaep_decode(c,ct);
    if(!rc)rc=pqc_oaep_decode(f,sk);
    if(!rc)rc=pqc_oaep_decode(hinv,sk+1053);
    if(!rc){pqc_oaep_multiply(temp,c,f);pqc_q7129_invntt_mont(temp,temp);
        for(unsigned i=0;i<648;++i){int16_t x=pqc_q7129_center(temp[i]);int v=x%3;v-=3*(v>1);v+=3*(v< -1);t[i]=(int16_t)v;}
        pqc_q7129_ntt(temp,t);fp16_poly_sub(c,c,temp,648);pqc_oaep_multiply(s,c,hinv);pqc_q7129_invntt(s,s);
        for(unsigned i=0;i<648;++i)bad|=(unsigned)(s[i]>1)|(unsigned)(s[i]< -1);
        pqc_oaep_short(input+194,t);rc=pqc_oaep_hash(mask,162,1,input+194,162);}
    if(!rc){bad|=pqc_oaep_sotp_check(s,mask);memcpy(input,sk+2106,32);pqc_oaep_short(input+32,s);rc=pqc_oaep_hash(sigma,64,5,input,356);}
    if(!rc)bad|=(unsigned)(pqc_ct_equal(ct+1053,sigma,32)^1);
    if(!rc&&!bad)memcpy(ss,sigma+32,32);else{pqc_secure_clear(ss,32);rc=-1;}
    pqc_secure_clear(c,sizeof c);pqc_secure_clear(f,sizeof f);pqc_secure_clear(hinv,sizeof hinv);pqc_secure_clear(s,sizeof s);pqc_secure_clear(t,sizeof t);pqc_secure_clear(temp,sizeof temp);pqc_secure_clear(mask,sizeof mask);pqc_secure_clear(input,sizeof input);pqc_secure_clear(sigma,sizeof sigma);return rc?-1:0;
}
static int keypair(uint8_t *p,uint8_t *s){return pqc_oaep_keypair_with_rng(p,1053,s,2138,NULL,NULL);}
static int encaps(uint8_t *c,uint8_t *k,const uint8_t *p){return pqc_oaep_encaps_with_rng(c,1085,k,32,p,1053,NULL,NULL);}
static int decaps(uint8_t *k,const uint8_t *c,const uint8_t *s){return pqc_oaep_decaps_checked(k,32,c,1085,s,2138);}
const pqc_kem *pqc_ngcc_oaep_algorithm(void)
{static const pqc_kem a={"OAEP-NTRU-648-fixed",1053,2138,1085,32,keypair,encaps,decaps};return &a;}
