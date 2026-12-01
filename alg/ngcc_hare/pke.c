#include "internal.h"
#include "code.h"
#include "compression.h"
#include "gf/gf2.h"
#include "poly/gf2x.h"
#include "util/secure_clear.h"
#include <string.h>
static int product(uint64_t out[327],const uint64_t a[327],const uint64_t b[327],uint64_t *workspace)
{return pqc_gf2x_mul_cyclic(out,a,b,20899,workspace,PQC_HARE_WORKSPACE_WORDS);}
int pqc_hare_pke_keypair(uint8_t pk[2629],uint8_t sk[16],const uint8_t seed[16])
{
    uint8_t seeds[32];pqc_ngcc_xof secret,public;uint64_t x[327],y[327],h[327],s[327],workspace[PQC_HARE_WORKSPACE_WORDS];
    int rc=pqc_hare_hash(seeds,32,0xb3,seed,16,NULL,0,NULL,0);
    if(!rc)rc=pqc_hare_stream_init(&secret,seeds);
    if(!rc)rc=pqc_hare_sample1(&secret,y,79);
    if(!rc)rc=pqc_hare_sample1(&secret,x,79);
    if(!rc)rc=pqc_hare_stream_init(&public,seeds+16);
    if(!rc)rc=pqc_hare_uniform(&public,h);
    if(!rc)rc=product(s,y,h,workspace);
    if(!rc){gf2_vector_xor(s,x,s,327);memcpy(pk,seeds+16,16);pqc_hare_store(pk+16,s,2613);memcpy(sk,seeds,16);}
    pqc_secure_clear(seeds,sizeof seeds);pqc_ngcc_xof_clear(&secret);pqc_ngcc_xof_clear(&public);pqc_secure_clear(x,sizeof x);pqc_secure_clear(y,sizeof y);pqc_secure_clear(h,sizeof h);pqc_secure_clear(s,sizeof s);pqc_secure_clear(workspace,sizeof workspace);return rc;
}
int pqc_hare_pke_enc(ciphertext_pke_t *ct,const uint8_t pk[2629],const uint8_t m[16],const uint8_t theta[16])
{
    pqc_ngcc_xof coins,public;uint64_t h[327],s[327],r1[327],r2[327],e[327],tmp[327],v[327]={0},workspace[PQC_HARE_WORKSPACE_WORDS];
    int rc=pqc_hare_stream_init(&coins,theta);
    if(!rc)rc=pqc_hare_stream_init(&public,pk);
    if(!rc)rc=pqc_hare_uniform(&public,h);
    if(!rc){pqc_hare_load(s,pk+16,2613,327);rc=pqc_hare_sample2(&coins,r2,79);}
    if(!rc)rc=pqc_hare_sample2(&coins,e,145);
    if(!rc)rc=pqc_hare_sample2(&coins,r1,79);
    if(!rc)rc=product(ct->u,r2,h,workspace);
    if(!rc){gf2_vector_xor(ct->u,r1,ct->u,327);code_encode(v,m);rc=product(tmp,r2,s,workspace);}
    if(!rc){gf2_vector_xor(tmp,e,tmp,327);gf2_vector_xor(v,v,tmp,320);ciphertext_compress(ct->m_tilde,ct->v2,v);}
    pqc_ngcc_xof_clear(&coins);pqc_ngcc_xof_clear(&public);pqc_secure_clear(h,sizeof h);pqc_secure_clear(s,sizeof s);pqc_secure_clear(r1,sizeof r1);pqc_secure_clear(r2,sizeof r2);pqc_secure_clear(e,sizeof e);pqc_secure_clear(tmp,sizeof tmp);pqc_secure_clear(v,sizeof v);pqc_secure_clear(workspace,sizeof workspace);return rc;
}
int pqc_hare_pke_dec(uint8_t m[16],const uint8_t sk[16],const ciphertext_pke_t *ct)
{
    pqc_ngcc_xof secret;uint64_t y[327],product_yu[327],v[327],workspace[PQC_HARE_WORKSPACE_WORDS];int rc=pqc_hare_stream_init(&secret,sk);
    if(!rc)rc=pqc_hare_sample1(&secret,y,79);
    if(!rc)rc=product(product_yu,y,ct->u,workspace);
    if(!rc){ciphertext_decompress(v,ct->m_tilde,ct->v2);gf2_vector_xor(v,v,product_yu,320);code_decode(m,v);}
    pqc_ngcc_xof_clear(&secret);pqc_secure_clear(y,sizeof y);pqc_secure_clear(product_yu,sizeof product_yu);pqc_secure_clear(v,sizeof v);pqc_secure_clear(workspace,sizeof workspace);return rc;
}
