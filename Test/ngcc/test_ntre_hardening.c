#include "../../alg/ngcc_ntre/internal.h"
#include "../../alg/ngcc_ntre/reference/poly.h"
#include "poly/fp16.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <string.h>
static int drng_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int bad_rng(void *ctx, uint8_t *out, size_t n)
{ (void)ctx; memset(out,0x37,n); return -1; }
static int zero(const uint8_t *p,size_t n)
{ for(size_t i=0;i<n;++i) if(p[i]) return 0; return 1; }
static int arithmetic(void)
{
    poly a,b,ta,tb,c;
    int64_t oracle[2*NTRE_N-1];
    uint8_t msg[NTRE_MSGBYTES],coins[NTRE_ERROR_RANDOMBYTES],encoded[NTRE_POLYBYTES];
    /* Every possible byte pair exercises all four truth-table cases at every
     * bit position, compared with the submitted branch expression. */
    for (unsigned m=0;m<256;++m) for(unsigned r=0;r<256;++r) {
        memset(msg,(int)m,sizeof(msg)); memset(coins,(int)r,sizeof(coins));
        poly_cbd1_prime(&a,msg,coins);
        for(unsigned i=0;i<NTRE_N;++i) {
            int bit=(m>>(i&7))&1, sign=(r>>(i&7))&1;
            if(a.coeffs[i]!=(bit ? 1-2*sign : 0)) return -1;
        }
    }
    /* Independent schoolbook multiplication in Z_q[x]/(x^648-x^324+1).
     * This verifies NTT order, its inverse, and Montgomery scale together. */
    for(unsigned test=0;test<4;++test) {
        memset(oracle,0,sizeof(oracle));
        for(unsigned i=0;i<NTRE_N;++i) {
            a.coeffs[i]=(int16_t)((int32_t)((i*17u+test*133u)%2593u)-1296);
            b.coeffs[i]=(int16_t)((int32_t)((i*i+test*711u)%2593u)-1296);
        }
        for(unsigned i=0;i<NTRE_N;++i) for(unsigned j=0;j<NTRE_N;++j)
            oracle[i+j]+=(int64_t)a.coeffs[i]*b.coeffs[j];
        for(int i=2*NTRE_N-2;i>=NTRE_N;--i) {
            oracle[i-NTRE_N/2]+=oracle[i];
            oracle[i-NTRE_N]-=oracle[i];
        }
        ta=a; tb=b; poly_ntt(&ta); poly_ntt(&tb); poly_basemul(&c,&ta,&tb); poly_invntt(&c);
        for(unsigned i=0;i<NTRE_N;++i)
            if((c.coeffs[i]-oracle[i])%NTRE_Q) return -1;
        /* Exact 12-bit shared encode/decode, including negative canonicalization. */
        poly_tobytes(encoded,&a); poly_frombytes(&b,encoded);
        for(unsigned i=0;i<NTRE_N;++i)
            if(b.coeffs[i]!=(a.coeffs[i]+NTRE_Q)%NTRE_Q) return -1;
    }
    /* The shared scalar reduction must agree with the submitted formula over
     * the complete documented multiplication range, sampled deterministically. */
    fp16_ctx field;
    if(fp16_init(&field,NTRE_Q)) return -1;
    uint32_t state=1;
    for(unsigned i=0;i<100000;++i) {
        state=state*1664525u+1013904223u;
        int32_t v=(int32_t)(state%(2u*32768u*NTRE_Q+1u))-32768*NTRE_Q;
        int16_t t=(int16_t)((int16_t)v * -1567);
        int16_t expected=(int16_t)((v-(int32_t)t*NTRE_Q)>>16);
        if(fp16_montgomery_reduce(v,&field)!=expected) return -1;
    }
    return 0;
}
int main(void)
{
    uint8_t seed[64]={0},pk[972],sk[1976],ct[972],ss[64],recovered[64],malformed[1976];
    DRNG_ctx rng;
    if(init_random_number(&rng,seed,64) ||
       pqc_ntre_keypair_with_rng(pk,972,sk,1976,drng_bytes,&rng) ||
       pqc_ntre_encaps_with_rng(ct,972,ss,64,pk,972,drng_bytes,&rng) ||
       pqc_ntre_decaps_checked(recovered,64,ct,972,sk,1976) || memcmp(ss,recovered,64)) return 1;
    /* NTRE's specified explicit rejection must erase ss for every modified byte. */
    for(size_t i=0;i<sizeof(ct);++i) {
        ct[i]^=1;
        memset(recovered,0xa5,sizeof(recovered));
        if(pqc_ntre_decaps_checked(recovered,64,ct,972,sk,1976)==0 || !zero(recovered,64)) return 1;
        ct[i]^=1;
    }
    /* Maximal 12-bit coefficients exercise noncanonical ciphertext and key
     * arithmetic at the input boundary under the memory/UB sanitizers. */
    memset(malformed,0xff,sizeof(malformed));
    if(pqc_ntre_decaps_checked(recovered,64,malformed,972,sk,1976)==0 || !zero(recovered,64) ||
       pqc_ntre_decaps_checked(recovered,64,ct,972,malformed,1976)==0 || !zero(recovered,64)) return 1;
    if(pqc_ntre_encaps_with_rng(ct,972,ss,64,malformed,972,drng_bytes,&rng)) return 1;
    memset(recovered,0xa5,sizeof(recovered));
    if(pqc_ntre_decaps_checked(recovered,64,ct,971,sk,1976)==0 || recovered[0]!=0xa5 ||
       pqc_ntre_decaps_checked(recovered,63,ct,972,sk,1976)==0 ||
       pqc_ntre_decaps_checked(recovered,64,ct,972,sk,1975)==0 ||
       pqc_ntre_decaps_checked(NULL,64,ct,972,sk,1976)==0 ||
       pqc_ntre_decaps_checked(recovered,64,NULL,972,sk,1976)==0 ||
       pqc_ntre_decaps_checked(recovered,64,ct,972,NULL,1976)==0 ||
       pqc_ntre_keypair_with_rng(pk,971,sk,1976,bad_rng,NULL)==0 ||
       pqc_ntre_keypair_with_rng(pk,972,sk,1975,bad_rng,NULL)==0 ||
       pqc_ntre_keypair_with_rng(NULL,972,sk,1976,bad_rng,NULL)==0 ||
       pqc_ntre_keypair_with_rng(pk,972,NULL,1976,bad_rng,NULL)==0 ||
       pqc_ntre_encaps_with_rng(ct,971,ss,64,pk,972,bad_rng,NULL)==0 ||
       pqc_ntre_encaps_with_rng(ct,972,ss,63,pk,972,bad_rng,NULL)==0 ||
       pqc_ntre_encaps_with_rng(ct,972,ss,64,pk,971,bad_rng,NULL)==0 ||
       pqc_ntre_encaps_with_rng(NULL,972,ss,64,pk,972,bad_rng,NULL)==0 ||
       pqc_ntre_encaps_with_rng(ct,972,NULL,64,pk,972,bad_rng,NULL)==0 ||
       pqc_ntre_encaps_with_rng(ct,972,ss,64,NULL,972,bad_rng,NULL)==0) return 1;
    if(pqc_ntre_keypair_with_rng(pk,972,sk,1976,bad_rng,NULL)==0 || !zero(pk,972) || !zero(sk,1976)) return 1;
    if(pqc_ntre_encaps_with_rng(ct,972,ss,64,pk,972,bad_rng,NULL)==0 || !zero(ct,972) || !zero(ss,64)) return 1;
    if(arithmetic()) { fputs("NTRE arithmetic regression failed\n",stderr); return 1; }
    const pqc_kem *api=pqc_ngcc_ntre_algorithm();
    if(strcmp(api->name,"NTRE-128") || api->public_key_bytes!=972 || api->secret_key_bytes!=1976 ||
       api->ciphertext_bytes!=972 || api->shared_secret_bytes!=64 ||
       api->keypair(pk,sk) || api->encaps(ct,ss,pk) || api->decaps(recovered,ct,sk) ||
       memcmp(ss,recovered,64)) return 1;
    puts("NTRE: 972 tamper cases, private boundaries, RNG, exhaustive sampler, NTT schoolbook and API passed");
    return 0;
}
