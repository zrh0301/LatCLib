#include "../../alg/ngcc_triq_kem/internal.h"
#include "../../alg/ngcc_triq_kex/internal.h"
#include "../../src/ngcc/triq128/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern const pqc_kem *pqc_ngcc_triq_kem_algorithm(void);
enum { RANGE,HASH,XOF,SECRET,FIXED,BD,MUL,OS,INIT,RANDOM,RM_ENC,RM_DEC,FFT,ROOTS,KINDS };
static unsigned seen[KINDS],armed,fail_kind,fail_at;
static int hit(unsigned kind){if(!armed)return 0;++seen[kind];return kind==fail_kind&&seen[kind]==fail_at;}
int __real_pqc_ngcc_xof_range(uint8_t*,size_t,const uint8_t*,size_t,uint64_t);
int __wrap_pqc_ngcc_xof_range(uint8_t *o,size_t n,const uint8_t *m,size_t mn,uint64_t at)
{return hit(RANGE)?-1:__real_pqc_ngcc_xof_range(o,n,m,mn,at);}
int __real_sm3hash(int,const unsigned char*,unsigned long long,unsigned char*);
int __wrap_sm3hash(int n,const unsigned char *m,unsigned long long mn,unsigned char *o)
{return hit(HASH)?-1:__real_sm3hash(n,m,mn,o);}
int __real_pseudoXOF(unsigned long long,const unsigned char*,unsigned long long,unsigned char*);
int __wrap_pseudoXOF(unsigned long long n,const unsigned char *m,unsigned long long mn,unsigned char *o)
{return hit(XOF)?-1:__real_pseudoXOF(n,m,mn,o);}
int __real_pqc_triq128_sample_secret(pqc_triq128_xof*,uint64_t*,unsigned);
int __wrap_pqc_triq128_sample_secret(pqc_triq128_xof *s,uint64_t *v,unsigned w)
{return hit(SECRET)?-1:__real_pqc_triq128_sample_secret(s,v,w);}
int __real_pqc_triq128_sample_fixed(pqc_triq128_xof*,uint64_t*,unsigned);
int __wrap_pqc_triq128_sample_fixed(pqc_triq128_xof *s,uint64_t *v,unsigned w)
{return hit(FIXED)?-1:__real_pqc_triq128_sample_fixed(s,v,w);}
int __real_pqc_triq128_sample_bd(pqc_triq128_xof*,uint64_t*,unsigned);
int __wrap_pqc_triq128_sample_bd(pqc_triq128_xof *s,uint64_t *v,unsigned w)
{return hit(BD)?-1:__real_pqc_triq128_sample_bd(s,v,w);}
int __real_pqc_gf2x_mul_cyclic(uint64_t*,const uint64_t*,const uint64_t*,size_t,uint64_t*,size_t);
int __wrap_pqc_gf2x_mul_cyclic(uint64_t *o,const uint64_t *a,const uint64_t *b,size_t n,uint64_t *w,size_t wn)
{return hit(MUL)?-1:__real_pqc_gf2x_mul_cyclic(o,a,b,n,w,wn);}
int __real_pqc_randombytes(uint8_t*,size_t,pqc_rng_func,void*);
int __wrap_pqc_randombytes(uint8_t *out,size_t n,pqc_rng_func cb,void *ctx)
{if(hit(OS))return -1;if(armed){memset(out,0x52,n);return 0;}return __real_pqc_randombytes(out,n,cb,ctx);}
int __real_init_random_number(DRNG_ctx*,const unsigned char*,unsigned long long);
int __wrap_init_random_number(DRNG_ctx *r,const unsigned char *s,unsigned long long n)
{return hit(INIT)?-1:__real_init_random_number(r,s,n);}
int __real_get_random_number(DRNG_ctx*,unsigned char*,unsigned long long);
int __wrap_get_random_number(DRNG_ctx *r,unsigned char *o,unsigned long long n)
{return hit(RANDOM)?-1:__real_get_random_number(r,o,n);}
int __real_pqc_reed_muller_encode(uint64_t*,const uint8_t*,size_t,unsigned);
int __wrap_pqc_reed_muller_encode(uint64_t *o,const uint8_t *m,size_t n,unsigned r)
{return hit(RM_ENC)?-1:__real_pqc_reed_muller_encode(o,m,n,r);}
int __real_pqc_reed_muller_decode(uint8_t*,const uint64_t*,size_t,unsigned);
int __wrap_pqc_reed_muller_decode(uint8_t *m,const uint64_t *i,size_t n,unsigned r)
{return hit(RM_DEC)?-1:__real_pqc_reed_muller_decode(m,i,n,r);}
int __real_pqc_gf256_11d_fft16(uint16_t*,const uint16_t*,size_t);
int __wrap_pqc_gf256_11d_fft16(uint16_t *o,const uint16_t *i,size_t n)
{return hit(FFT)?-1:__real_pqc_gf256_11d_fft16(o,i,n);}
int __real_pqc_gf256_11d_fft16_roots_xor(uint8_t*,const uint16_t*);
int __wrap_pqc_gf256_11d_fft16_roots_xor(uint8_t *o,const uint16_t *i)
{return hit(ROOTS)?-1:__real_pqc_gf256_11d_fft16_roots_xor(o,i);}

typedef struct {
    const pqc_kem *kem;const pqc_kex *kex;uint8_t *a,*b;
    uint8_t kp[2054],ks[2102],ct[4086],ss[16];
    uint8_t pa[2054],pb[2054],sa[2134],sb[2134],m1[6148],m2[8180];
    uint8_t out[8180],key[16],outsk[2134];size_t on,kn;
} fixture;
static int fill(const uint8_t *p,size_t n,uint8_t x)
{for(size_t i=0;i<n;++i)if(p[i]!=x)return 0;return 1;}
static int prepare(fixture *f,unsigned op)
{
    armed=0;
    if(op>=4) {
        if(f->kex->session_init(f->a,f->kex->session_bytes,0,f->sa,2134,f->pb,2054,(const uint8_t*)"ID_A",4,(const uint8_t*)"ID_B",4)||
           f->kex->session_init(f->b,f->kex->session_bytes,1,f->sb,2134,f->pa,2054,(const uint8_t*)"ID_A",4,(const uint8_t*)"ID_B",4))return -1;
        if(op>=5&&f->kex->step(f->a,f->kex->session_bytes,NULL,0,f->m1,6148,&f->on,NULL,0,&f->kn)!=PQC_KEX_MORE)return -1;
        if(op==6&&f->kex->step(f->b,f->kex->session_bytes,f->m1,6148,f->m2,8180,&f->on,f->key,16,&f->kn)!=PQC_KEX_DONE)return -1;
    }
    memset(f->out,0xa5,sizeof(f->out));memset(f->key,0xa5,16);memset(f->outsk,0xa5,sizeof(f->outsk));f->on=f->kn=123;
    memset(seen,0,sizeof(seen));return 0;
}
static int operation(fixture *f,unsigned op)
{
    if(op==0)return f->kem->keypair(f->out,f->outsk);
    if(op==1)return f->kem->encaps(f->out,f->key,f->kp);
    if(op==2)return f->kem->decaps(f->key,f->ct,f->ks);
    if(op==3)return f->kex->keypair(f->out,2054,f->outsk,2134);
    if(op==4)return f->kex->step(f->a,f->kex->session_bytes,NULL,0,f->out,6148,&f->on,NULL,0,&f->kn);
    if(op==5)return f->kex->step(f->b,f->kex->session_bytes,f->m1,6148,f->out,8180,&f->on,f->key,16,&f->kn);
    return f->kex->step(f->a,f->kex->session_bytes,f->m2,8180,NULL,0,&f->on,f->key,16,&f->kn);
}
static int rejected(fixture *f,unsigned op)
{
    if(op==0)return fill(f->out,2054,0)&&fill(f->outsk,2102,0);
    if(op==1)return fill(f->out,4086,0)&&fill(f->key,16,0);
    if(op==2)return fill(f->key,16,0);
    if(op==3)return fill(f->out,2054,0)&&fill(f->outsk,2134,0);
    return !f->on&&!f->kn&&fill(op==5?f->b:f->a,f->kex->session_bytes,0)&&fill(f->out,sizeof(f->out),0xa5)&&fill(f->key,16,0xa5);
}
int main(void)
{
    fixture f={0};f.kem=pqc_ngcc_triq_kem_algorithm();f.kex=pqc_ngcc_triq_kex_algorithm();
    f.a=malloc(f.kex->session_bytes);f.b=malloc(f.kex->session_bytes);if(!f.a||!f.b)return 1;
    if(f.kem->keypair(f.kp,f.ks)||f.kem->encaps(f.ct,f.ss,f.kp)||f.kex->keypair(f.pa,2054,f.sa,2134)||f.kex->keypair(f.pb,2054,f.sb,2134))return 1;
    unsigned tested=0;
    for(unsigned op=0;op<7;++op) {
        if(prepare(&f,op))return 1;
        armed=1;fail_at=0;
        int expected=op>=5?PQC_KEX_DONE:0;
        if(operation(&f,op)!=expected){fprintf(stderr,"baseline op %u\n",op);return 1;}
        unsigned totals[KINDS];memcpy(totals,seen,sizeof(totals));armed=0;
        for(unsigned kind=0;kind<KINDS;++kind)for(unsigned nth=1;nth<=totals[kind];++nth) {
            /* Stream primitive is independently fully fault-tested. Here
             * cover first/mid/last and all fixed sampler block boundaries. */
            if(kind==RANGE&&nth!=1&&nth!=8&&nth!=9&&nth!=256&&nth!=257&&nth!=(totals[kind]+1)/2&&nth!=totals[kind])continue;
            if(prepare(&f,op))return 1;
            fail_kind=kind;fail_at=nth;armed=1;
            int rc=operation(&f,op);armed=0;
            if(rc!=-1||!rejected(&f,op)){fprintf(stderr,"unpropagated op=%u kind=%u nth=%u rc=%d\n",op,kind,nth,rc);return 1;}
            ++tested;
        }
    }
    f.kex->session_clear(f.a,f.kex->session_bytes);f.kex->session_clear(f.b,f.kex->session_bytes);free(f.a);free(f.b);
    printf("TriQ: %u primitive/sampler/RNG failure cases propagated across KEM and every KEX step\n",tested);return 0;
}
