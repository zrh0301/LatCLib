#include "internal.h"
#include "poly/gf2x.h"
#include "gf/gf2.h"
#include "util/secure_clear.h"
#include <string.h>
static void add(uint64_t *out,const uint64_t *a,const uint64_t *b,size_t n)
{gf2_vector_xor(out,a,b,n);}
static int mul(uint64_t out[205],const uint64_t a[205],const uint64_t b[205],uint64_t scratch[PQC_QUBE_WORKSPACE_WORDS])
{return pqc_gf2x_mul_cyclic(out,a,b,13109,scratch,PQC_QUBE_WORKSPACE_WORDS);}
int pqc_qube_pke_keypair(uint8_t pk[3294],uint8_t sk[16],const uint8_t rho[16])
{
    uint8_t seeds[32];uint64_t h1[205],h2[205],y[205],x1[205],x2[205],tmp[205],scratch[PQC_QUBE_WORKSPACE_WORDS];pqc_qube_stream stream;
    int rc=pqc_qube_hash(seeds,32,1,rho,16,NULL,0,NULL,0);
    if(!rc)rc=pqc_qube_public_h(h1,h2,seeds);
    if(!rc){pqc_qube_stream_init(&stream,seeds+16);rc=pqc_qube_sample(&stream,y,76);}
    if(!rc)rc=pqc_qube_sample(&stream,x1,74);
    if(!rc)rc=pqc_qube_sample(&stream,x2,74);
    if(!rc)rc=mul(tmp,h1,y,scratch);
    if(!rc){add(tmp,tmp,x1,205);pqc_qube_store(pk+16,tmp,1639);rc=mul(tmp,h2,y,scratch);}
    if(!rc){add(tmp,tmp,x2,205);pqc_qube_store(pk+1655,tmp,1639);memcpy(pk,seeds,16);memcpy(sk,seeds+16,16);}
    pqc_secure_clear(seeds,sizeof seeds);pqc_secure_clear(&stream,sizeof stream);pqc_secure_clear(h1,sizeof h1);pqc_secure_clear(h2,sizeof h2);pqc_secure_clear(y,sizeof y);pqc_secure_clear(x1,sizeof x1);pqc_secure_clear(x2,sizeof x2);pqc_secure_clear(tmp,sizeof tmp);pqc_secure_clear(scratch,sizeof scratch);return rc;
}
int pqc_qube_pke_enc(pqc_qube_ciphertext *ct,const uint8_t pk[3294],const uint8_t m[16],const uint8_t coins[16])
{
    uint64_t h1[205],h2[205],s1[205],s2[205],f1[205],f2[205],e[205],g[205],tmp1[205],tmp2[205],scratch[PQC_QUBE_WORKSPACE_WORDS];pqc_qube_stream stream;
    int rc=pqc_qube_public_h(h1,h2,pk);
    if(!rc){pqc_qube_load(s1,pk+16,1639,205);pqc_qube_load(s2,pk+1655,1639,205);pqc_qube_stream_init(&stream,coins);rc=pqc_qube_sample(&stream,f1,29);}
    if(!rc)rc=pqc_qube_sample(&stream,f2,29);
    if(!rc)rc=pqc_qube_sample(&stream,e,83);
    if(!rc)rc=pqc_qube_sample(&stream,g,27);
    if(!rc)rc=mul(tmp1,h1,f1,scratch);
    if(!rc)rc=mul(tmp2,h2,f2,scratch);
    if(!rc){add(ct->u,tmp1,tmp2,205);add(ct->u,ct->u,g,205);rc=pqc_qube_code_encode(ct->v,m);}
    if(!rc)rc=mul(tmp1,s1,f1,scratch);
    if(!rc)rc=mul(tmp2,s2,f2,scratch);
    if(!rc){add(tmp1,tmp1,tmp2,205);add(tmp1,tmp1,e,205);add(ct->v,ct->v,tmp1,204);}
    pqc_secure_clear(&stream,sizeof stream);pqc_secure_clear(h1,sizeof h1);pqc_secure_clear(h2,sizeof h2);pqc_secure_clear(s1,sizeof s1);pqc_secure_clear(s2,sizeof s2);pqc_secure_clear(f1,sizeof f1);pqc_secure_clear(f2,sizeof f2);pqc_secure_clear(e,sizeof e);pqc_secure_clear(g,sizeof g);pqc_secure_clear(tmp1,sizeof tmp1);pqc_secure_clear(tmp2,sizeof tmp2);pqc_secure_clear(scratch,sizeof scratch);return rc;
}
int pqc_qube_pke_dec(uint8_t m[16],const uint8_t sk[16],const pqc_qube_ciphertext *ct)
{
    uint64_t y[205],tmp[205],em[204],scratch[PQC_QUBE_WORKSPACE_WORDS];pqc_qube_stream stream;pqc_qube_stream_init(&stream,sk);
    int rc=pqc_qube_sample(&stream,y,76);
    if(!rc)rc=mul(tmp,ct->u,y,scratch);
    if(!rc){add(em,tmp,ct->v,204);rc=pqc_qube_code_decode(m,em);}
    pqc_secure_clear(&stream,sizeof stream);pqc_secure_clear(y,sizeof y);pqc_secure_clear(tmp,sizeof tmp);pqc_secure_clear(em,sizeof em);pqc_secure_clear(scratch,sizeof scratch);return rc;
}
