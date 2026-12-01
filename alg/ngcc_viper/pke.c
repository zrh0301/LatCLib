#include "internal.h"
#include "poly/poly16.h"
#include "util/secure_clear.h"
#include <string.h>
static void pack(uint8_t *out,const uint16_t *p,unsigned bits)
{ fp16_poly_encode(out,(const int16_t *)p,256,bits); }
static void unpack(uint16_t *p,const uint8_t *in,unsigned bits)
{ fp16_poly_decode((int16_t *)p,in,256,bits); }
static void quantize(uint8_t *out,const uint16_t *p,const uint16_t *d,unsigned bits)
{
    viper_poly q;unsigned shift=12-bits,mask=(1u<<bits)-1;
    for(unsigned i=0;i<256;++i)q[i]=(uint16_t)(((((p[i]+d[i])&4095)+(1u<<(shift-1)))>>shift)&mask);
    pack(out,q,bits);pqc_secure_clear(q,sizeof q);
}
static void reconstruct(uint16_t *p,const uint8_t *in,const uint16_t *d,unsigned bits)
{ unpack(p,in,bits);for(unsigned i=0;i<256;++i)p[i]=(uint16_t)(((p[i]<<(12-bits))-d[i])&4095); }
static int sample(viper_poly s[2],const uint8_t seed[32])
{
    uint8_t buf[256];int rc=pqc_viper_xof(buf,256,seed,32,256);
    if(!rc){fp16_poly_cbd_contiguous((int16_t *)s,512,buf,2);for(unsigned i=0;i<2;++i)for(unsigned j=0;j<256;++j)s[i][j]&=4095;}
    pqc_secure_clear(buf,sizeof buf);return rc;
}
static int dither(viper_poly du[2],viper_poly dv,const uint8_t mu[32])
{
    uint8_t input[48]={0},buf[448];memcpy(input,"ViperDither",11);memcpy(input+16,mu,32);
    int rc=pqc_viper_xof(buf,448,input,48,128);
    if(!rc){unpack(du[0],buf,3);unpack(du[1],buf+96,3);unpack(dv,buf+192,8);}
    pqc_secure_clear(input,sizeof input);pqc_secure_clear(buf,sizeof buf);return rc;
}
/* Fuse public A expansion with the matrix product; all input indices are public. */
static int matvec(viper_poly out[2],viper_poly dpk[2],const uint8_t rho[32],const viper_poly s[2],unsigned transpose,uint16_t *workspace)
{
    uint8_t input[36],buf[384];viper_poly a,t;int rc=0;
    memcpy(input,rho,32);input[35]=0;memset(out,0,2*sizeof(viper_poly));
    for(unsigned i=0;!rc&&i<2;++i)for(unsigned j=0;!rc&&j<2;++j){
        input[32]=0x41;input[33]=(uint8_t)(transpose?j:i);input[34]=(uint8_t)(transpose?i:j);
        rc=pqc_viper_xof(buf,384,input,36,128);
        if(!rc){unpack(a,buf,12);rc=pqc_poly256_mul_negacyclic_pow2(t,a,s[j],12,workspace,PQC_POLY256_POW2_WORKSPACE_WORDS);}
        if(!rc)for(unsigned k=0;k<256;++k)out[i][k]=(uint16_t)((out[i][k]+t[k])&4095);
    }
    for(unsigned i=0;!rc&&i<2;++i){
        input[32]=0x44;input[33]=(uint8_t)i;input[34]=0;rc=pqc_viper_xof(buf,64,input,36,128);
        if(!rc)unpack(dpk[i],buf,2);
    }
    pqc_secure_clear(input,sizeof input);pqc_secure_clear(buf,sizeof buf);pqc_secure_clear(a,sizeof a);pqc_secure_clear(t,sizeof t);return rc;
}
static int dot(viper_poly out,const viper_poly a[2],const viper_poly b[2],uint16_t *workspace)
{
    viper_poly t;int rc=0;memset(out,0,sizeof(viper_poly));
    for(unsigned i=0;!rc&&i<2;++i){rc=pqc_poly256_mul_negacyclic_pow2(t,a[i],b[i],12,workspace,PQC_POLY256_POW2_WORKSPACE_WORDS);if(!rc)for(unsigned j=0;j<256;++j)out[j]=(uint16_t)((out[j]+t[j])&4095);}
    pqc_secure_clear(t,sizeof t);return rc;
}
int pqc_viper_pke_keypair(uint8_t pk[608],uint8_t sk[768],const uint8_t rho[32],const uint8_t seed[32])
{
    viper_poly s[2],b[2],dpk[2];uint16_t workspace[PQC_POLY256_POW2_WORKSPACE_WORDS];int rc=sample(s,seed);
    if(!rc)rc=matvec(b,dpk,rho,s,0,workspace);
    if(!rc){memcpy(pk,rho,32);for(unsigned i=0;i<2;++i){quantize(pk+32+288*i,b[i],dpk[i],9);pack(sk+384*i,s[i],12);}}
    pqc_secure_clear(s,sizeof s);pqc_secure_clear(b,sizeof b);pqc_secure_clear(dpk,sizeof dpk);pqc_secure_clear(workspace,sizeof workspace);return rc;
}
int pqc_viper_pke_enc(uint8_t ct[736],const uint8_t pk[608],const uint8_t m[16],const uint8_t omega[48])
{
    viper_poly r[2],u[2],b[2],dpk[2],du[2],dv,acc,t;uint16_t workspace[PQC_POLY256_POW2_WORKSPACE_WORDS];int rc=sample(r,omega);
    if(!rc)rc=matvec(u,dpk,pk,r,1,workspace);
    if(!rc)rc=dither(du,dv,omega+16);
    if(!rc){for(unsigned i=0;i<2;++i){reconstruct(b[i],pk+32+288*i,dpk[i],9);quantize(ct+288*i,u[i],du[i],9);}pqc_viper_e8_encode(acc,m);rc=dot(t,b,r,workspace);}
    if(!rc){for(unsigned i=0;i<256;++i)acc[i]=(uint16_t)((acc[i]+t[i])&4095);quantize(ct+576,acc,dv,4);memcpy(ct+704,omega+16,32);}
    pqc_secure_clear(r,sizeof r);pqc_secure_clear(u,sizeof u);pqc_secure_clear(b,sizeof b);pqc_secure_clear(dpk,sizeof dpk);pqc_secure_clear(du,sizeof du);
    pqc_secure_clear(dv,sizeof dv);pqc_secure_clear(acc,sizeof acc);pqc_secure_clear(t,sizeof t);pqc_secure_clear(workspace,sizeof workspace);return rc;
}
int pqc_viper_pke_dec(uint8_t m[16],const uint8_t sk[768],const uint8_t ct[736])
{
    viper_poly s[2],u[2],du[2],dv,w,t;uint16_t workspace[PQC_POLY256_POW2_WORKSPACE_WORDS];int rc=dither(du,dv,ct+704);
    if(!rc){for(unsigned i=0;i<2;++i){unpack(s[i],sk+384*i,12);reconstruct(u[i],ct+288*i,du[i],9);}reconstruct(w,ct+576,dv,4);rc=dot(t,s,u,workspace);}
    if(!rc){for(unsigned i=0;i<256;++i)w[i]=(uint16_t)((w[i]-t[i])&4095);pqc_viper_e8_decode(m,w);}
    pqc_secure_clear(s,sizeof s);pqc_secure_clear(u,sizeof u);pqc_secure_clear(du,sizeof du);pqc_secure_clear(dv,sizeof dv);pqc_secure_clear(w,sizeof w);pqc_secure_clear(t,sizeof t);pqc_secure_clear(workspace,sizeof workspace);return rc;
}
