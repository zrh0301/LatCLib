/* AFS-KEX C128 EKeyGen, CombK, ExtractPK. The polynomial operations and
 * encodings are identical to BW-C128, and live in this shared primitive layer.
 * Pinned source: ngcc-harness12facd9, kex02 Reference AFS_KEX_C128/indcpa.c.
 */
#include "ngcc/bw128.h"
#include "indcpa.h"
#include "polyvec.h"
#include "poly.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>

static int ephemeral(uint8_t pk[784],uint8_t sk[768],const uint8_t matrix_seed[16],
                     const uint8_t seed[16])
{
    polyvec a[2],s,e,t;int rc=-1;
    if(gen_matrix(a,matrix_seed,0))goto done;
    for(unsigned i=0;i<2;i++)if(poly_getnoise_eta1(&s.vec[i],seed,(uint8_t)i))goto done;
    for(unsigned i=0;i<2;i++)if(poly_getnoise_eta1(&e.vec[i],seed,(uint8_t)(i+2)))goto done;
    polyvec_ntt(&s);polyvec_ntt(&e);
    for(unsigned i=0;i<2;i++){
        polyvec_basemul_acc_montgomery(&t.vec[i],&a[i],&s);
        poly_tomont(&t.vec[i]);
    }
    polyvec_add(&t,&t,&e);polyvec_reduce(&t);
    polyvec_tobytes(sk,&s);polyvec_tobytes(pk,&t);memcpy(pk+768,matrix_seed,16);rc=0;
done:
    pqc_secure_clear(&s,sizeof(s));pqc_secure_clear(&e,sizeof(e));
    pqc_secure_clear(&t,sizeof(t));return rc;
}

static int vector_canonical(const uint8_t *p)
{
    uint32_t invalid=0;
    for(unsigned i=0;i<768;i+=3){
        uint32_t a=p[i]|((uint32_t)(p[i+1]&15)<<8);
        uint32_t b=(p[i+1]>>4)|((uint32_t)p[i+2]<<4);
        invalid|=(3328u-a)>>31;invalid|=(3328u-b)>>31;
    }
    return invalid==0;
}
int pqc_bw128_public_canonical(const uint8_t *pk)
{return pk&&vector_canonical(pk);}
int pqc_bw128_secret_canonical(const uint8_t *sk)
{
    return sk&&vector_canonical(sk)&&vector_canonical(sk+768)&&
           pqc_ct_equal(sk+1552,sk+768,17);
}
int pqc_bw128_composite(uint8_t *cpk,uint8_t *csk,const uint8_t *sk,const uint8_t *seed)
{
    uint8_t epk[784],esk[768];polyvec a,b,c;int rc=-1;
    if(!cpk||!csk||!seed||!pqc_bw128_secret_canonical(sk))goto done;
    if(ephemeral(epk,esk,sk+1536,seed))goto done;
    polyvec_frombytes(&a,sk+768);polyvec_frombytes(&b,epk);
    polyvec_add(&c,&a,&b);polyvec_reduce(&c);polyvec_tobytes(cpk,&c);
    memcpy(cpk+768,sk+1536,16);
    polyvec_frombytes(&a,sk);polyvec_frombytes(&b,esk);
    polyvec_add(&c,&a,&b);polyvec_reduce(&c);polyvec_tobytes(csk,&c);
    memcpy(csk+768,cpk,784);memcpy(csk+1552,cpk,17);memcpy(csk+1569,sk+1569,16);rc=0;
done:
    pqc_secure_clear(epk,sizeof(epk));pqc_secure_clear(esk,sizeof(esk));
    pqc_secure_clear(&a,sizeof(a));pqc_secure_clear(&b,sizeof(b));pqc_secure_clear(&c,sizeof(c));
    return rc;
}
int pqc_bw128_extract(uint8_t *pk,const uint8_t *cpk,const uint8_t *seed)
{
    uint8_t epk[784],esk[768];polyvec a,b,c;int rc=-1;
    if(!pk||!seed||!pqc_bw128_public_canonical(cpk))goto done;
    if(ephemeral(epk,esk,cpk+768,seed))goto done;
    polyvec_frombytes(&a,cpk);polyvec_frombytes(&b,epk);
    for(unsigned i=0;i<2;i++)poly_sub(&c.vec[i],&a.vec[i],&b.vec[i]);
    polyvec_reduce(&c);polyvec_tobytes(pk,&c);memcpy(pk+768,cpk+768,16);rc=0;
done:
    pqc_secure_clear(esk,sizeof(esk));pqc_secure_clear(epk,sizeof(epk));
    pqc_secure_clear(&a,sizeof(a));pqc_secure_clear(&b,sizeof(b));pqc_secure_clear(&c,sizeof(c));
    return rc;
}
