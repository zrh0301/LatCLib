/* Rudraksh2-128-I, submitted reference byte domains and Minal decoder.
 * See reference files for source revision. Matrix rows use caller-local
 * storage; all XOF errors propagate and no rejection path aborts the process. */
#include "internal.h"
#include "reference/polyvec.h"
#include "reference/reduce.h"
#include "poly/poly16.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>

static const fp16_ctx field={3329,62209,9,1353};

static int row(polyvec *out,const uint8_t seed[16],unsigned row_index,int transposed)
{
    uint8_t in[19],raw[768],buf[768];
    int16_t coeffs[64];
    int rc=-1;
    memcpy(in,seed,16);
    for(unsigned j=0;j<9;++j) {
        in[16]=(uint8_t)(transposed?row_index:j);
        in[17]=(uint8_t)(transposed?j:row_index);
        size_t count=0;
        for(unsigned counter=0;counter<256 && count<64;++counter) {
            in[18]=(uint8_t)counter;
            if(pseudoXOF(sizeof(raw)*8,in,sizeof(in)*8,raw))goto cleanup;
            /* The submitted stream reverses bytes within each 64-bit word. */
            for(unsigned k=0;k<sizeof(raw);++k)buf[k]=raw[k^7];
            count+=fp16_poly_rej_uniform12(coeffs+count,64-count,buf,sizeof(buf),&field);
        }
        if(count!=64)goto cleanup;
        for(unsigned k=0;k<64;++k)out->vec[j].coeffs[k]=(uint16_t)coeffs[k];
    }
    rc=0;
cleanup:
    pqc_secure_clear(in,sizeof(in));pqc_secure_clear(raw,sizeof(raw));
    pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(coeffs,sizeof(coeffs));
    return rc;
}

static int noise(poly *out,const uint8_t seed[16],unsigned nonce)
{
    uint8_t in[17],buf[32];int16_t t[64];
    memcpy(in,seed,16);in[16]=(uint8_t)nonce;
    int rc=pseudoXOF(256,in,136,buf);
    if(!rc) {
        fp16_poly_cbd(t,64,buf,2);
        /* Preserve the submission's q-centered, rather than canonical CBD. */
        for(unsigned i=0;i<64;++i)out->coeffs[i]=(uint16_t)(t[i]+3329);
    }
    pqc_secure_clear(in,sizeof(in));pqc_secure_clear(buf,sizeof(buf));
    pqc_secure_clear(t,sizeof(t));return rc?-1:0;
}

int pqc_rudraksh_pke_keypair(uint8_t *pk,uint8_t *sk,pqc_ngcc_rng *rng)
{
    uint8_t seed[16],expanded[32];
    polyvec a,e,p,s;
    int rc=-1;
    if(pqc_ngcc_rng_bytes(rng,seed,16)||pseudoXOF(256,seed,128,expanded))goto cleanup;
    for(unsigned i=0;i<9;++i)if(noise(&s.vec[i],expanded+16,i))goto cleanup;
    for(unsigned i=0;i<9;++i)if(noise(&e.vec[i],expanded+16,9+i))goto cleanup;
    polyvec_ntt(&s);
    for(unsigned i=0;i<9;++i) {
        if(row(&a,expanded,i,1))goto cleanup;
        polyvec_basemul_acc_montgomery(&p.vec[i],&a,&s);
    }
    polyvec_ntt(&e);polyvec_add(&p,&p,&e);
    polyvec_tobytes(sk,&s);polyvec_tobytes(pk,&p);memcpy(pk+864,expanded,16);
    rc=0;
cleanup:
    pqc_secure_clear(seed,sizeof(seed));pqc_secure_clear(expanded,sizeof(expanded));
    pqc_secure_clear(&a,sizeof(a));pqc_secure_clear(&e,sizeof(e));
    pqc_secure_clear(&p,sizeof(p));pqc_secure_clear(&s,sizeof(s));return rc;
}

int pqc_rudraksh_pke_enc(uint8_t *ct,const uint8_t *m,const uint8_t *pk,const uint8_t *coins)
{
    polyvec a,s,p,e,b;poly v,k,epp;int rc=-1;
    polyvec_frombytes(&p,pk);poly_frommsg(&k,m);
    for(unsigned i=0;i<9;++i)if(noise(&s.vec[i],coins,i))goto cleanup;
    for(unsigned i=0;i<9;++i)if(noise(&e.vec[i],coins,9+i))goto cleanup;
    if(noise(&epp,coins,18))goto cleanup;
    polyvec_ntt(&s);
    for(unsigned i=0;i<9;++i) {
        if(row(&a,pk+864,i,0))goto cleanup;
        polyvec_basemul_acc_montgomery(&b.vec[i],&a,&s);
    }
    polyvec_basemul_acc_montgomery(&v,&p,&s);
    polyvec_invntt_tomont(&b);poly_invntt_tomont(&v);
    polyvec_add(&b,&b,&e);poly_add(&v,&v,&epp);poly_add(&v,&v,&k);
    polyvec_compress(ct,&b);poly_compress(ct+864,&v);rc=0;
cleanup:
    pqc_secure_clear(&a,sizeof(a));pqc_secure_clear(&s,sizeof(s));
    pqc_secure_clear(&p,sizeof(p));pqc_secure_clear(&e,sizeof(e));
    pqc_secure_clear(&b,sizeof(b));pqc_secure_clear(&v,sizeof(v));
    pqc_secure_clear(&k,sizeof(k));pqc_secure_clear(&epp,sizeof(epp));return rc;
}

void pqc_rudraksh_pke_dec(uint8_t *m,const uint8_t *ct,const uint8_t *sk)
{
    polyvec b,s;poly v,mp;
    polyvec_decompress(&b,ct);poly_decompress(&v,ct+864);
    polyvec_frombytes(&s,sk);polyvec_ntt(&b);
    polyvec_basemul_acc_montgomery(&mp,&s,&b);poly_invntt_tomont(&mp);
    /* Preserve the submitted lazy representatives (occasionally >= q).
     * Normalizing here would change its decoder, and does not uniformly
     * improve nearest-codeword decisions. Its DFR model gap remains. */
    poly_sub(&mp,&v,&mp);poly_tomsg(m,&mp);
    pqc_secure_clear(&b,sizeof(b));pqc_secure_clear(&s,sizeof(s));
    pqc_secure_clear(&v,sizeof(v));pqc_secure_clear(&mp,sizeof(mp));
}
