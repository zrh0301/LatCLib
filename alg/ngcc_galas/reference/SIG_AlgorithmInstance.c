#include "operation.h"
/*
 * SIG_AlgorithmInstance.c - GALAS signature scheme over the NGCC interface.
 *
 * KeyGen samples (x, k), rejects invalid Gala OWF inputs, and outputs
 * pk = x || y and sk = x || k with y = Gala_k(x).
 *
 * Sign assembles the FAEST-style VOLEitH transcript:
 * BAVC/VOLE commitment, VOLE consistency proof, masked Gala witness,
 * degree-3 QuickSilver proof, final Delta/grinding counter, and BAVC opening.
 *
 * Verify reconstructs the verifier VOLE view and checks the VOLE, QuickSilver,
 * Fiat-Shamir, and BAVC opening equations against the serialized transcript.
 */
#include "SIG_AlgorithmInstance.h"
#include "instances.h"
#include "gf2n.h"
#include "owf.h"
#include "xof.h"
#include "bavc.h"
#include "vole.h"
#include "random_oracle.h"
#include "sign_helpers.h"
#include "challenge.h"
#include "vole_check_ref.h"
#include "qs_proof_ref.h"
#include "qs_full_constraints.h"
#include "bf.h"
#include "ngcc/rng.h"
#include "util/secure_clear.h"

#include <string.h>
#include <stdlib.h>

static const galas_paramset_t* active_ps(void) { return galas_get_paramset(GALAS_INSTANCE); }

/* FAEST-style key layout for Galas:
   public key  pk = x || y
   secret key  sk = x || k */
#define SK_INPUT(sk) (sk)
#define SK_KEY(sk, lb) ((sk) + (lb))
#define PK_INPUT(pk) (pk)
#define PK_OUTPUT(pk, lb) ((pk) + (lb))

unsigned long long sig_get_pk_len_bytes(void)  { return active_ps()->p.pk_bytes; }
unsigned long long sig_get_sk_len_bytes(void)  { return active_ps()->p.sk_bytes; }
unsigned long long sig_get_sn_len_bytes(void)  { return active_ps()->p.sig_bytes; }

int sig_keygen(pqc_ngcc_rng *rng,unsigned char* pk,unsigned long long* pn,
               unsigned char* sk,unsigned long long* sn) {
    const galas_owf_params *P=galas_owf_params_for(160);gf_ctx ctx;
    uint8_t k[20],x[20],y[20];int rc=-1;
    if(gf_init(&ctx,160)||!P)goto cleanup;
    for(unsigned attempt=0;attempt<1024;++attempt) {
        if(pqc_ngcc_rng_bytes(rng,k,20)||pqc_ngcc_rng_bytes(rng,x,20))goto cleanup;
        if((k[0]&3)!=3)continue;
        if(galas_owf_eval(P,&ctx,y,x,k))continue;
        memcpy(pk,x,20);memcpy(pk+20,y,20);memcpy(sk,x,20);memcpy(sk+20,k,20);
        *pn=*sn=40;rc=0;break;
    }
cleanup:
    pqc_secure_clear(k,sizeof k);pqc_secure_clear(x,sizeof x);pqc_secure_clear(y,sizeof y);return rc;
}

/* FAEST-style signature layout:
 *   c                  (tau-1) * ell_hat_bytes
 *   vole_check_proof   lambda/8 + 2
 *   d                  ell/8
 *   qs_proof           2 * lambda/8     (degree-3 QuickSilver proof slot)
 *   decom              tau * 2*lambda/8 + T_open * lambda/8
 *   delta              lambda/8
 *   iv_pre             20
 *   ctr                4
 */
static unsigned witness_bits(unsigned lambda) { return (5u * lambda) / 2u; }
static unsigned witness_bytes(unsigned lambda) { return witness_bits(lambda) / 8u; }
static unsigned ell_hat_bits(unsigned lambda) {
    return witness_bits(lambda) + 3u * lambda + 16u;
}
static unsigned ell_hat_bytes(unsigned lambda) { return (ell_hat_bits(lambda) + 7u) / 8u; }
static unsigned vole_check_bytes(unsigned lambda) {
    return lambda / 8u + 2u;
}
static unsigned qs_proof_bytes(unsigned lambda) { return 2u * (lambda / 8u); }
static unsigned challenge1_bytes(unsigned lambda) { return 5u * (lambda / 8u) + 8u; }
static unsigned challenge2_bytes(unsigned lambda) { return 3u * (lambda / 8u) + 8u; }

static size_t sig_c_len(const galas_paramset_t* ps) {
    return (size_t)(ps->p.tau - 1u) * ell_hat_bytes(ps->p.lambda);
}
static size_t sig_decom_len(const galas_paramset_t* ps) {
    const unsigned lb = galas_lambda_bytes(ps);
    return (size_t)ps->p.tau * 2u * lb + (size_t)ps->p.T_open * lb;
}
static size_t sig_off_vole_check(const galas_paramset_t* ps) { return sig_c_len(ps); }
static size_t sig_off_d(const galas_paramset_t* ps) {
    return sig_off_vole_check(ps) + vole_check_bytes(ps->p.lambda);
}
static size_t sig_off_qs(const galas_paramset_t* ps) {
    return sig_off_d(ps) + witness_bytes(ps->p.lambda);
}
static size_t sig_off_decom(const galas_paramset_t* ps) {
    return sig_off_qs(ps) + qs_proof_bytes(ps->p.lambda);
}
static size_t sig_off_delta(const galas_paramset_t* ps) {
    return sig_off_decom(ps) + sig_decom_len(ps);
}
static size_t sig_off_iv_pre(const galas_paramset_t* ps) {
    return sig_off_delta(ps) + galas_lambda_bytes(ps);
}
static size_t sig_off_ctr(const galas_paramset_t* ps) {
    return sig_off_iv_pre(ps) + GALAS_IV_SIZE;
}
static size_t sig_total_len(const galas_paramset_t* ps) {
    return sig_off_ctr(ps) + sizeof(uint32_t);
}

static void le32_store(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)v;
    out[1] = (uint8_t)(v >> 8);
    out[2] = (uint8_t)(v >> 16);
    out[3] = (uint8_t)(v >> 24);
}

static uint32_t le32_load(const uint8_t in[4]) {
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static void hash_iv_from_pre(galas_operation *op, uint8_t* iv, const uint8_t* iv_pre, unsigned lambda) {
    galas_H4_ctx ctx;
    galas_H4_init(op, &ctx, lambda);
    galas_H4_update(&ctx, iv_pre);
    galas_H4_final(&ctx, iv);
}

static void hash_r_iv_pre(galas_operation *op, uint8_t* rootkey, uint8_t* iv_pre,
                          const uint8_t* sk_key, unsigned sk_len,
                          const uint8_t* mu, unsigned mu_len,
                          unsigned lambda) {
    galas_H3_ctx ctx;
    galas_H3_init(op, &ctx, lambda);
    galas_H3_update(&ctx, sk_key, sk_len);
    galas_H3_update(&ctx, mu, mu_len);
    galas_H3_final(&ctx, rootkey, lambda / 8u, iv_pre);
}

static void hash_challenge_1(galas_operation *op, uint8_t* chall_1, const uint8_t* mu,
                             const uint8_t* commit_check, const uint8_t* c,
                             const uint8_t* iv, const galas_paramset_t* ps) {
    const unsigned lambda = ps->p.lambda;
    const unsigned lb = lambda / 8u;
    galas_H2_ctx ctx;
    galas_H2_init(op, &ctx, lambda);
    galas_H2_update(&ctx, mu, 2u * lb);
    galas_H2_update(&ctx, commit_check, 2u * lb);
    galas_H2_update(&ctx, c, sig_c_len(ps));
    galas_H2_update(&ctx, iv, GALAS_IV_SIZE);
    galas_H2_1_final(&ctx, chall_1, challenge1_bytes(lambda));
}

static void hash_challenge_2_init(galas_operation *op, galas_H2_ctx* ctx, const uint8_t* chall_1,
                                  unsigned lambda) {
    galas_H2_init(op, ctx, lambda);
    galas_H2_update(ctx, chall_1, challenge1_bytes(lambda));
}

static void hash_challenge_2_final(galas_H2_ctx* ctx, uint8_t* chall_2,
                                   const uint8_t* d, unsigned lambda) {
    galas_H2_update(ctx, d, witness_bytes(lambda));
    galas_H2_2_final(ctx, chall_2, challenge2_bytes(lambda));
}

static void hash_challenge_3(galas_operation *op, uint8_t* delta, const uint8_t* chall_2,
                             const uint8_t* qs_check, const uint8_t* qs_proof,
                             uint32_t ctr, unsigned lambda) {
    uint8_t ctrbuf[4];
    le32_store(ctrbuf, ctr);
    galas_H2_ctx ctx;
    galas_H2_init(op, &ctx, lambda);
    galas_H2_update(&ctx, chall_2, challenge2_bytes(lambda));
    galas_H2_update(&ctx, qs_check, lambda / 8u);
    galas_H2_update(&ctx, qs_proof, qs_proof_bytes(lambda));
    galas_H2_update(&ctx, ctrbuf, sizeof(ctrbuf));
    galas_H2_3_final(&ctx, delta, lambda / 8u);
}

static void build_galas_witness(uint8_t* w, const gf_ctx* ctx,
                                const galas_owf_params* P,
                                const uint8_t* x, const uint8_t* k) {
    const unsigned lb = ctx->nbytes;
    const unsigned m_bytes = lb / 2u;

    uint8_t rho0[GALAS_MAX_LAMBDA_BYTES] = {0};
    uint8_t rho1[GALAS_MAX_LAMBDA_BYTES] = {0};
    uint8_t rho2[GALAS_MAX_LAMBDA_BYTES] = {0};
    for (unsigned i = 0; i < lb; ++i) {
        rho0[i] = x[i] ^ k[i] ^ P->c0[i];
        rho1[i] = k[i] ^ P->c1[i];
        rho2[i] = k[i] ^ P->c2[i];
    }

    gf_limb_t r0[GF_LIMBS(512)], r1[GF_LIMBS(512)], r2[GF_LIMBS(512)];
    gf_limb_t a0[GF_LIMBS(512)], a1[GF_LIMBS(512)], a2[GF_LIMBS(512)];
    uint8_t a0_bytes[GALAS_MAX_LAMBDA_BYTES] = {0};
    uint8_t a1_bytes[GALAS_MAX_LAMBDA_BYTES] = {0};
    uint8_t a2_bytes[GALAS_MAX_LAMBDA_BYTES] = {0};

    gf_from_bytes(ctx, r0, rho0);
    gf_from_bytes(ctx, r1, rho1);
    gf_from_bytes(ctx, r2, rho2);
    galas_apply_lin_map(ctx, a0, r0, P->M0);
    galas_apply_lin_map(ctx, a1, r1, P->M1);
    galas_apply_lin_map(ctx, a2, r2, P->M2);
    gf_to_bytes(ctx, a0_bytes, a0);
    gf_to_bytes(ctx, a1_bytes, a1);
    gf_to_bytes(ctx, a2_bytes, a2);

    memset(w, 0, witness_bytes(ctx->n));
    memcpy(w, k, lb);
    galas_compute_sigma(w + lb, a0_bytes, ctx, P);
    galas_compute_sigma(w + lb + m_bytes, a1_bytes, ctx, P);
    galas_compute_sigma(w + lb + 2u * m_bytes, a2_bytes, ctx, P);
}

int sig_sign(galas_operation *op,unsigned char* sk,unsigned long long sk_len_bytes,
             unsigned char* m,unsigned long long m_len_bytes,
             unsigned char* sn,unsigned long long* sn_len_bytes) {
    const galas_paramset_t* ps=active_ps();
    const unsigned lambda=160,lb=20,wb=50,eb=112;
    const galas_owf_params* P=galas_owf_params_for(lambda);
    gf_ctx ctx;int rc=-1;galas_bavc_t vc={0};
    uint8_t pk_x[20],pk_y[20],pk[40],mu[40],rootkey[20],iv_pre[20],iv[20];
    uint8_t u[112],witness[50],chall_1[108],chall_2[68],qs_check[20];
    uint8_t *vbuf=NULL,*v[160];uint16_t i_delta[20];
    if(sk_len_bytes!=40||m_len_bytes>SIZE_MAX||m_len_bytes>(UINT64_C(1)<<60)||
       sig_total_len(ps)!=5964||gf_init(&ctx,lambda)||!P)return -1;
    memcpy(pk_x,sk,lb);
    if(galas_owf_eval(P,&ctx,pk_y,pk_x,sk+lb))goto cleanup;
    memcpy(pk,pk_x,lb);memcpy(pk+lb,pk_y,lb);
    galas_hash_mu(op,mu,pk,40,m,(size_t)m_len_bytes,lambda);
    hash_r_iv_pre(op,rootkey,iv_pre,sk+lb,lb,mu,40,lambda);
    hash_iv_from_pre(op,iv,iv_pre,lambda);if(op->failed)goto cleanup;
    vbuf=malloc((size_t)lambda*eb);if(!vbuf)goto cleanup;
    for(unsigned i=0;i<lambda;++i)v[i]=vbuf+(size_t)i*eb;
    galas_vole_commit(op,rootkey,iv,ell_hat_bits(lambda),ps,&vc,sn,u,v);
    if(op->failed)goto cleanup;
    hash_challenge_1(op,chall_1,mu,vc.h,sn,iv,ps);
    build_galas_witness(witness,&ctx,P,pk_x,sk+lb);
    if(op->failed||!galas_constraints_eval(&ctx,P,sk+lb,witness+20,witness+30,witness+40,pk_x,pk_y))goto cleanup;
    uint8_t *d=sn+sig_off_d(ps);
    for(unsigned i=0;i<wb;++i)d[i]=witness[i]^u[i];
    galas_H2_ctx c2ctx;hash_challenge_2_init(op,&c2ctx,chall_1,lambda);
    galas_vole_check_sender(sn+sig_off_vole_check(ps),&c2ctx,chall_1,u,v,ps);
    hash_challenge_2_final(&c2ctx,chall_2,d,lambda);
    if(op->failed)goto cleanup;
    memcpy(u,witness,wb);
    uint8_t *qs_proof=sn+sig_off_qs(ps);
    if(galas_qs_prove(qs_proof,qs_check,u,v,chall_2,pk_x,pk_y,ps))goto cleanup;
    uint8_t *decom=sn+sig_off_decom(ps),*delta=sn+sig_off_delta(ps);
    memcpy(sn+sig_off_iv_pre(ps),iv_pre,20);
    uint32_t ctr=0;int opened=0;
    for(;ctr!=UINT32_MAX&&!opened&&!op->failed;++ctr) {
        hash_challenge_3(op,delta,chall_2,qs_check,qs_proof,ctr,lambda);
        if(op->failed)break;
        if(!galas_check_chall_3(delta,lambda,ps->p.w_grind)||!galas_decode_all_chall_3(i_delta,delta,ps))continue;
        if(galas_bavc_open(op,&vc,i_delta,decom,ps))opened=1;
    }
    if(!opened||op->failed)goto cleanup;
    le32_store(sn+sig_off_ctr(ps),ctr-1u);*sn_len_bytes=5964;rc=0;
cleanup:
    if(vbuf){pqc_secure_clear(vbuf,(size_t)lambda*eb);free(vbuf);}galas_bavc_clear(&vc);
    pqc_secure_clear(pk_x,sizeof pk_x);pqc_secure_clear(pk_y,sizeof pk_y);pqc_secure_clear(pk,sizeof pk);
    pqc_secure_clear(mu,sizeof mu);pqc_secure_clear(rootkey,sizeof rootkey);pqc_secure_clear(iv_pre,sizeof iv_pre);pqc_secure_clear(iv,sizeof iv);
    pqc_secure_clear(u,sizeof u);pqc_secure_clear(witness,sizeof witness);pqc_secure_clear(chall_1,sizeof chall_1);pqc_secure_clear(chall_2,sizeof chall_2);pqc_secure_clear(qs_check,sizeof qs_check);
    return rc;
}

int sig_verify(galas_operation *op,unsigned char* pk,unsigned long long pk_len_bytes,
               unsigned char* sn,unsigned long long sn_len_bytes,
               unsigned char* m,unsigned long long m_len_bytes) {
    const galas_paramset_t* ps=active_ps();const unsigned lambda=160,lb=20,eb=112;
    if(pk_len_bytes!=40||sn_len_bytes!=5964||m_len_bytes>SIZE_MAX||m_len_bytes>(UINT64_C(1)<<60))return -1;
    const uint8_t *proof=sn+sig_off_vole_check(ps),*d=sn+sig_off_d(ps),*qs_proof=sn+sig_off_qs(ps);
    const uint8_t *decom=sn+sig_off_decom(ps),*delta=sn+sig_off_delta(ps),*iv_pre=sn+sig_off_iv_pre(ps);
    const uint32_t ctr=le32_load(sn+sig_off_ctr(ps));
    uint8_t iv[20],mu[40],hcom[40],chall_1[108],chall_2[68],qs_check[20],delta_check[20];
    uint16_t i_delta[20];uint8_t *q[160],*qbuf=NULL;int rc=-1;
    if(!galas_check_chall_3(delta,lambda,ps->p.w_grind)||!galas_decode_all_chall_3(i_delta,delta,ps))return -1;
    hash_iv_from_pre(op,iv,iv_pre,lambda);galas_hash_mu(op,mu,pk,40,m,(size_t)m_len_bytes,lambda);
    if(op->failed)goto cleanup;
    qbuf=calloc(lambda,eb);if(!qbuf)goto cleanup;
    for(unsigned i=0;i<lambda;++i)q[i]=qbuf+(size_t)i*eb;
    if(!galas_vole_reconstruct(op,hcom,q,iv,i_delta,decom,sn,ell_hat_bits(lambda),ps)||op->failed)goto cleanup;
    hash_challenge_1(op,chall_1,mu,hcom,sn,iv,ps);
    galas_H2_ctx c2ctx;hash_challenge_2_init(op,&c2ctx,chall_1,lambda);
    galas_H2_update(&c2ctx,proof,vole_check_bytes(lambda));
    galas_vole_check_receiver(&c2ctx,chall_1,proof,q,delta,ps);
    hash_challenge_2_final(&c2ctx,chall_2,d,lambda);
    if(op->failed||galas_qs_verify(qs_check,qs_proof,q,d,delta,chall_2,pk,pk+lb,ps))goto cleanup;
    hash_challenge_3(op,delta_check,chall_2,qs_check,qs_proof,ctr,lambda);
    if(!op->failed&&!memcmp(delta,delta_check,lb))rc=0;
cleanup:
    if(qbuf){pqc_secure_clear(qbuf,(size_t)lambda*eb);free(qbuf);}
    pqc_secure_clear(iv,sizeof iv);pqc_secure_clear(mu,sizeof mu);pqc_secure_clear(hcom,sizeof hcom);
    pqc_secure_clear(chall_1,sizeof chall_1);pqc_secure_clear(chall_2,sizeof chall_2);pqc_secure_clear(qs_check,sizeof qs_check);pqc_secure_clear(delta_check,sizeof delta_check);return rc;
}
