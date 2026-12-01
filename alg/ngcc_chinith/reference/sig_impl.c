#include "sig_impl_internal.h"
/* Fixed protocol and parameter-instance bytes; no terminator is absorbed.
 * The label contains only the Chinith namespace and protocol instance.
 * ASCII: Chinith/sm4th_d3_128f_tight
 */
static const uint8_t protocol_domain[] = {
    0x43, 0x68, 0x69, 0x6e, 0x69, 0x74, 0x68, 0x2f, 0x73, 0x6d, 0x34, 0x74,
    0x68, 0x5f, 0x64, 0x33, 0x5f, 0x31, 0x32, 0x38, 0x66, 0x5f, 0x74, 0x69,
    0x67, 0x68, 0x74,
};
#include "utils_sm4/sm4.h"
#include "sm4th_sm4_128.h"



// sm4th.Sign line 3: mu = H2_0(D_p || pk || msg; 2 * lambda protocol bits).
// The concrete output length is selected in H2_output_len().
void hash_mu(const params_t* params, uint8_t* mu, const uint8_t* owf_input,
             size_t owf_input_size, const uint8_t* owf_output, size_t owf_output_size,
             const uint8_t* msg, size_t msglen, unsigned int lambda) {
  (void)lambda;
  H2_context_t h1_ctx;
  H2_init(&h1_ctx, params->op);
  /* Prefix the message digest with the fixed protocol domain. */
  H2_update(&h1_ctx, protocol_domain, sizeof(protocol_domain));
  H2_update(&h1_ctx, owf_input, owf_input_size);
  H2_update(&h1_ctx, owf_output, owf_output_size);
  H2_update(&h1_ctx, msg, msglen);
  H2_0_final(params, &h1_ctx, mu);
}

void hash_iv(const params_t* params, uint8_t* iv, const uint8_t* iv_pre,
             unsigned int lambda) {
  (void)lambda;
  H4_context_t h4_ctx;
  H4_init(&h4_ctx, params->op);
  H4_update(params, &h4_ctx, iv_pre);
  H4_final(params, &h4_ctx, iv);
}

// sm4th.Sign: line 4 + line 5, (r, iv_pre) = H3(owf_key, mu, rho), owf_key = sk->owf_key
void hash_r_iv(const params_t* params, uint8_t* root_key, uint8_t* iv_pre,
               uint8_t* iv, const uint8_t* owf_key, const uint8_t* mu,
               const uint8_t* rho, size_t rho_size, unsigned int lambda) {
  const unsigned int lambda_bytes = params->lambda_bytes;

  {
    H3_context_t h3_ctx;
    H3_init(&h3_ctx, params->op);
    /* D_p is bound through mu; H3 directly absorbs
     * only owf_key, mu and rho, followed by its existing purpose suffix. */
    H3_update(&h3_ctx, owf_key, lambda_bytes);
    H3_update(&h3_ctx, mu, lambda_bytes * 2);
    H3_update(&h3_ctx, rho, rho_size);

    // root_kay is r, used as GGM tree root
    H3_final(params, &h3_ctx, root_key, iv_pre);
  }

  // Given iv_pre, compute iv = H4(iv_pre)
  hash_iv(params, iv, iv_pre, lambda);
}

// sm4th.Sign: line 8
void hash_challenge_1(const params_t* params, uint8_t* chall_1,
                      const uint8_t* mu, const uint8_t* hcom, const uint8_t* c,
                      const uint8_t* iv, unsigned int lambda, unsigned int ell,
                      unsigned int tau) {
  (void)ell;
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int ell_hat_bytes = params->ell_hat_bytes;
  const unsigned int hcom_bytes = params->n_leaf * params->prg_block_bytes;

  H2_context_t h2_ctx;
  H2_init(&h2_ctx, params->op);
  H2_update(&h2_ctx, mu, lambda_bytes * 2);
  H2_update(&h2_ctx, hcom, hcom_bytes);
  H2_update(&h2_ctx, c, ell_hat_bytes * (tau - 1));
  H2_update(&h2_ctx, iv, params->iv_bytes);
  H2_1_final(params, &h2_ctx, chall_1);
}

void hash_challenge_2_init(const params_t* params, H2_context_t* h2_ctx, const uint8_t* chall_1,
                           const uint8_t* u_tilde, unsigned int lambda) {
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int u_tilde_bytes = lambda_bytes + UNIVERSAL_HASH_B;

  H2_init(h2_ctx, params->op);
  H2_update(h2_ctx, chall_1, 5 * lambda_bytes + 8);
  H2_update(h2_ctx, u_tilde, u_tilde_bytes);
}

void hash_challenge_2_update_v_tilde(H2_context_t* h2_ctx, const uint8_t* v_tilde,
                                     unsigned int lambda) {
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int v_tilde_bytes = lambda_bytes + UNIVERSAL_HASH_B;

  H2_update(h2_ctx, v_tilde, v_tilde_bytes);
}

void hash_challenge_2_update_v_tilde_batch(H2_context_t* h2_ctx, const uint8_t* v_tilde_batch,
                                           size_t lanes, unsigned int lambda) {
  const unsigned int lambda_bytes = lambda / 8;
  const size_t v_tilde_bytes = (size_t)lambda_bytes + UNIVERSAL_HASH_B;
  H2_update(h2_ctx, v_tilde_batch, lanes * v_tilde_bytes);
}

// ell = 1280
void hash_challenge_2_finalize(const params_t* params, uint8_t* chall_2,
                               H2_context_t* h2_ctx, const uint8_t* d,
                               const unsigned int lambda, unsigned int ell) {
  (void)lambda;
  const unsigned int ell_bytes = ell / 8;
  H2_update(h2_ctx, d, ell_bytes);
  H2_2_final(params, h2_ctx, chall_2);
}

void hash_challenge_3_init(const params_t* params, H2_context_t* h2_ctx, const uint8_t* chall_2,
                           const uint8_t* a0_tilde, const uint8_t* a_tilde, unsigned int lambda,
                           unsigned int deg) {
  const unsigned int lambda_bytes = lambda / 8;
  const unsigned int num_a_tilde = deg - 1;

  H2_init(h2_ctx, params->op);
  H2_update(h2_ctx, chall_2, 3 * lambda_bytes + 8);
  /* Bind a0 separately, followed by every serialized proof coefficient. */
  H2_update(h2_ctx, a0_tilde, lambda_bytes);
  H2_update(h2_ctx, a_tilde, lambda_bytes * num_a_tilde);
}

void hash_challenge_3_final(const params_t* params, uint8_t* chall_3,
                            const H2_context_t* ctx, uint32_t ctr,
                            unsigned int lambda) {
  (void)lambda;
  H2_3_final_u32_le(params, ctx, ctr, chall_3);
}

void hash_challenge_3_final_batch4(const params_t* params, uint8_t* const chall_3[4],
                                   const H2_context_t* ctx, uint32_t ctr_base,
                                   size_t lane_count, unsigned int lambda) {
  (void)lambda;
  H2_3_final_u32_le_batch4(params, ctx, ctr_base, chall_3, lane_count);
}

void hash_challenge_3(const params_t* params, uint8_t* chall_3,
                      const uint8_t* chall_2, const uint8_t* a0_tilde, const uint8_t* a_tilde,
                      const uint8_t* ctr, unsigned int lambda) {
  H2_context_t h2_ctx;
  hash_challenge_3_init(params, &h2_ctx, chall_2, a0_tilde, a_tilde, lambda, params->deg);
  H2_update(&h2_ctx, ctr, sizeof(uint32_t));
  H2_3_final(params, &h2_ctx, chall_3);
}

bool check_challenge_3(const uint8_t* chall_3, unsigned int start, unsigned int lambda) {
  if (start >= lambda) {
    return true;
  }

  unsigned int byte_i = start / 8;
  const unsigned int start_bit = start & 7u;
  if (start_bit) {
    const uint8_t mask = (uint8_t)(0xFFu << start_bit);
    if (chall_3[byte_i] & mask) {
      return false;
    }
    ++byte_i;
  }

  const unsigned int full_end = lambda / 8;
  for (; byte_i < full_end; ++byte_i) {
    if (chall_3[byte_i]) {
      return false;
    }
  }

  const unsigned int tail_bits = lambda & 7u;
  if (tail_bits) {
    const uint8_t mask = (uint8_t)((1u << tail_bits) - 1u);
    if (chall_3[full_end] & mask) {
      return false;
    }
  }

  return true;
}

static inline uint8_t chall3_get_bits4(const uint8_t* chall_3, unsigned int bit_pos,
                                       unsigned int lambda_bits) {
  const unsigned int byte_pos = bit_pos >> 3;
  const unsigned int shift = bit_pos & 7u;
  const unsigned int chall_bytes = (lambda_bits + 7u) >> 3;

  uint16_t word = chall_3[byte_pos];
  if (byte_pos + 1u < chall_bytes) {
    word |= (uint16_t)chall_3[byte_pos + 1u] << 8;
  }
  return (uint8_t)((word >> shift) & 0x0Fu);
}

/* Branchless masked xor for 4 lanes packed as batch[ lane * stride + j ].
 * bits low 4 bits indicate whether to xor u_tilde into each lane. */
static inline void xor_u_tilde_masked_batch4(uint8_t* batch, size_t stride,
                                             const uint8_t* u_tilde, size_t utilde_bytes,
                                             uint8_t bits) {
  const uint8_t m0 = (uint8_t)-(int)((bits >> 0) & 1u);
  const uint8_t m1 = (uint8_t)-(int)((bits >> 1) & 1u);
  const uint8_t m2 = (uint8_t)-(int)((bits >> 2) & 1u);
  const uint8_t m3 = (uint8_t)-(int)((bits >> 3) & 1u);
  uint8_t* q0 = batch + 0u * stride;
  uint8_t* q1 = batch + 1u * stride;
  uint8_t* q2 = batch + 2u * stride;
  uint8_t* q3 = batch + 3u * stride;

  for (size_t j = 0; j < utilde_bytes; ++j) {
    const uint8_t u = u_tilde[j];
    q0[j] ^= (uint8_t)(u & m0);
    q1[j] ^= (uint8_t)(u & m1);
    q2[j] ^= (uint8_t)(u & m2);
    q3[j] ^= (uint8_t)(u & m3);
  }
}

int sm4th_sign(const params_t* params, uint8_t* sig, const uint8_t* msg, size_t msg_len,
                const uint8_t* owf_key, const uint8_t* owf_input, const uint8_t* owf_output,
                const uint8_t* witness, const uint8_t* rho, size_t rholen) {
  sm4th_timing_reset("sign");
  SIG_TSTART(t_sign_total);
  const unsigned int ell           = params->ell;
  /* Hash the prefix before the final field-and-B-bit mask. */
  const unsigned int vh_x0_bits = params->ell_hat_bits - params->lambda_f - 8u * UNIVERSAL_HASH_B;
  const unsigned int ell_bytes     = params->ell_bytes;
  const unsigned int lambda        = params->lambda;
  const unsigned int lambda_f      = params->lambda_f;
  const unsigned int lambda_f_bytes = params->lambda_f_bytes;
  const unsigned int tau           = params->tau;
  const unsigned int ell_hat       = params->ell_hat_bits;
  const unsigned int ell_hat_bytes = params->ell_hat_bytes;
  const unsigned int w_grind       = params->w_grind;
  const unsigned int utilde_bytes  = params->utilde_bytes;

  SIG_PRINT("[%s sign] start\n", proto_name);

  SIG_TSTART(t_sign_alloc_mu);
  uint8_t mu[32];

  SIG_TEND("sign.misc_alloc_mu", t_sign_alloc_mu);
  SIG_TSTART(t_hash_mu);
  hash_mu(params, mu, owf_input, SM4_BLOCK_SIZE, owf_output, SM4_BLOCK_SIZE, msg, msg_len, lambda);
  SIG_TEND("sign.hash_mu", t_hash_mu);
  SIG_PRINT("[%s sign] hash_mu done\n", proto_name);

  SIG_TSTART(t_sign_alloc_rootkey);
  uint8_t rootkey[32];
  uint8_t iv[IV_SIZE];

  SIG_TEND("sign.misc_alloc_rootkey", t_sign_alloc_rootkey);
  SIG_TSTART(t_hash_r_iv);
  hash_r_iv(params, rootkey, signature_iv_pre(params, sig), iv, owf_key, mu, rho, rholen, lambda);
  SIG_TEND("sign.hash_r_iv", t_hash_r_iv);
  SIG_PRINT("[%s sign] hash_r_iv done\n", proto_name);

  if (params->op->failed) return -1;
  bavc_t bavc = {0};
  SIG_TSTART(t_sign_alloc_vole);
  uint8_t u[288];

  uint8_t *V[160];

  V[0] = calloc(lambda_f, ell_hat_bytes);
  if (!V[0]) return -1;
  for (unsigned int i = 1; i < lambda_f; ++i) {
    V[i] = V[0] + i * ell_hat_bytes;
  }
  SIG_TEND("sign.misc_alloc_vole", t_sign_alloc_vole);
  SIG_TSTART(t_vole_commit);
  if (!vole_commit(params, rootkey, iv, ell_hat, &bavc, signature_c(params, sig, 0), u, V)) {
    free(V[0]); bavc_clear(&bavc); return -1;
  }
  SIG_TEND("sign.vole_commit", t_vole_commit);
  SIG_PRINT("[%s sign] vole_commit done\n", proto_name);

  SIG_TSTART(t_sign_alloc_chall1);
  uint8_t chall_1[108];

  SIG_TEND("sign.misc_alloc_chall1", t_sign_alloc_chall1);
  SIG_TSTART(t_chall_1);
  hash_challenge_1(params, chall_1, mu, bavc.h, signature_c(params, sig, 0), iv, lambda, ell, tau);
  SIG_TEND("sign.hash_challenge_1.pseudoXOF_5lambda+64", t_chall_1);
  SIG_PRINT("[%s sign] chall_1 done\n", proto_name);

  SIG_TSTART(t_u_tilde);

  SIG_TEND("sign.vole_hash_u_tilde", t_u_tilde);
  SIG_PRINT("[%s sign] u_tilde done\n", proto_name);

  H2_context_t chall_2_ctx;
  SIG_TSTART(t_chall_2_total);
  vole_hash_precomp_t vh_precomp_sign;
  const int has_vh_precomp_sign =
      vole_hash_precompute_init(&vh_precomp_sign, chall_1, vh_x0_bits, lambda_f);
  if (!has_vh_precomp_sign) { free(V[0]); bavc_clear(&bavc); return -1; }
  vole_hash_precomp(signature_u_tilde(params, sig), &vh_precomp_sign, u);
  hash_challenge_2_init(params, &chall_2_ctx, chall_1, signature_u_tilde(params, sig), lambda_f);

  {
    uint8_t V_tilde_batch[4u * utilde_bytes];
    uint8_t* V_tilde0 = V_tilde_batch + 0u * utilde_bytes;
    uint8_t* V_tilde1 = V_tilde_batch + 1u * utilde_bytes;
    uint8_t* V_tilde2 = V_tilde_batch + 2u * utilde_bytes;
    uint8_t* V_tilde3 = V_tilde_batch + 3u * utilde_bytes;
    unsigned int i = 0;
    for (; i + 3 < lambda_f; i += 4) {
      vole_hash_4_precomp(V_tilde0, V_tilde1, V_tilde2, V_tilde3, &vh_precomp_sign, V[i],
                          V[i + 1], V[i + 2], V[i + 3]);
      hash_challenge_2_update_v_tilde_batch(&chall_2_ctx, V_tilde_batch, 4u, lambda_f);
    }
    if (i + 1 < lambda_f) {
      vole_hash_2_precomp(V_tilde0, V_tilde1, &vh_precomp_sign, V[i], V[i + 1]);
      hash_challenge_2_update_v_tilde_batch(&chall_2_ctx, V_tilde_batch, 2u, lambda_f);
      i += 2;
    }
    if (i < lambda_f) {
      vole_hash_precomp(V_tilde0, &vh_precomp_sign, V[i]);
      hash_challenge_2_update_v_tilde(&chall_2_ctx, V_tilde0, lambda_f);
    }
  }
  vole_hash_precompute_clear(&vh_precomp_sign);

  xor_u8_array(witness, u, signature_d(params, sig), ell_bytes);

  SIG_TSTART(t_sign_alloc_chall2);
  uint8_t chall_2[68];

  SIG_TEND("sign.misc_alloc_chall2", t_sign_alloc_chall2);
  hash_challenge_2_finalize(params, chall_2, &chall_2_ctx, signature_d(params, sig), lambda_f, ell);
  SIG_TEND("sign.hash_challenge_2.pseudoXOF_3lambda+64", t_chall_2_total);
  SIG_PRINT("[%s sign] chall_2 done\n", proto_name);

  SIG_TSTART(t_sign_alloc_a0);
  uint8_t a0_tilde[20];

  SIG_TEND("sign.misc_alloc_a0", t_sign_alloc_a0);
  SIG_TSTART(t_sm4_prove);
  sm4_128_prover(params, a0_tilde, signature_a1_tilde(params, sig),
                 signature_a2_tilde(params, sig), witness, u + ell_bytes, V, owf_input,
                 owf_output, chall_2);
  SIG_TEND("sign.sm4_prove", t_sm4_prove);
  SIG_PRINT("[%s sign] sm4_prove done\n", proto_name);

  SIG_TSTART(t_sign_free_vole);
  free(V[0]); V[0] = NULL;

  SIG_TEND("sign.misc_free_vole", t_sign_free_vole);

  H2_context_t chall_3_ctx;
  SIG_TSTART(t_chall_3);
  /* Include the prover a0 before the serialized a1..a(d-1). */
  hash_challenge_3_init(params, &chall_3_ctx, chall_2, a0_tilde, signature_a1_tilde(params, sig), lambda_f,
                        params->deg);

  uint8_t chall_3_batch[4][params->lambda_f_bytes];
  uint8_t* chall_3_ptrs[4] = {
      chall_3_batch[0], chall_3_batch[1], chall_3_batch[2], chall_3_batch[3]};
  SIG_TSTART(t_sign_alloc_chall3_decode);
  uint16_t decoded_chall_3[21];

  SIG_TEND("sign.misc_alloc_chall3_decode", t_sign_alloc_chall3_decode);

  uint32_t ctr = 0;
  bool signing_ok = false;
  for (;;) {
    hash_challenge_3_final_batch4(params, chall_3_ptrs, &chall_3_ctx, ctr, 4u, lambda);
    if (params->op->failed) break;

    bool done = false;
    for (size_t lane = 0; lane < 4u; ++lane) {
      const uint8_t* chall_3 = chall_3_ptrs[lane];
      if (!check_challenge_3(chall_3, lambda_f - w_grind, lambda_f)) {
        continue;
      }
      if (!decode_all_chall_3(params, decoded_chall_3, chall_3)) {
        continue;
      }
      if (bavc_open(params, signature_decom_i(params, sig), &bavc, decoded_chall_3)) {
        memcpy(signature_chall_3(params, sig), chall_3, lambda_f_bytes);
        ctr += (uint32_t)lane;
        signing_ok = true;
        done = true;
        break;
      }
    }

    if (params->op->failed) break;
    if (done) {
      break;
    }
    /* Failed grinding and opening trials share one bounded counter. */
    if (!signature_next_ctr_batch(&ctr)) {
      break;
    }
  }

  SIG_TEND("sign.challenge_3_loop.pseudoXOF_lambda", t_chall_3);
  SIG_PRINT("[%s sign] challenge_3 loop done\n", proto_name);
  SIG_TSTART(t_sign_cleanup);
  new_hash_clear(&chall_3_ctx);
  bavc_clear(&bavc);

  ctr = htole32(ctr);
  memcpy(signature_ctr(params, sig), &ctr, sizeof(ctr));




  SIG_TEND("sign.misc_cleanup", t_sign_cleanup);
  SIG_TEND("sign.total", t_sign_total);
  sm4th_timing_report("sign");
  SIG_PRINT("[%s sign] end\n", proto_name);
  if (!signing_ok || params->op->failed) {
    memset(sig, 0, params->sig_size);
  }
  return signing_ok ? 0 : -1;
}

int sm4th_verify(const params_t* params, const uint8_t* msg, size_t msglen,
                 const uint8_t* sig, const uint8_t* owf_input, const uint8_t* owf_output) {
  sm4th_timing_reset("verify");
  SIG_TSTART(t_verify_total);
  const unsigned int ell           = params->ell;
  /* Hash the prefix before the final field-and-B-bit mask. */
  const unsigned int vh_x0_bits = params->ell_hat_bits - params->lambda_f - 8u * UNIVERSAL_HASH_B;
  const unsigned int lambda        = params->lambda;
  const unsigned int lambda_f      = params->lambda_f;
  const unsigned int lambda_f_bytes = params->lambda_f_bytes;
  const unsigned int tau           = params->tau;
  const unsigned int ell_hat       = params->ell_hat_bits;
  const unsigned int ell_hat_bytes = params->ell_hat_bytes;
  const unsigned int utilde_bytes  = params->utilde_bytes;

  SIG_PRINT("[%s verify] start\n", proto_name);

  SIG_TSTART(t_check_chall3);
  if (!check_challenge_3(dsignature_chall_3(params, sig), lambda_f - params->w_grind,
                         lambda_f)) {
    SIG_TEND("verify.check_challenge_3", t_check_chall3);
    SIG_TEND("verify.total", t_verify_total);
    sm4th_timing_report("verify");
    return -1;
  }
  SIG_TEND("verify.check_challenge_3", t_check_chall3);

  SIG_TSTART(t_verify_alloc_mu);
  uint8_t mu[32];

  SIG_TEND("verify.misc_alloc_mu", t_verify_alloc_mu);
  SIG_TSTART(t_hash_mu_v);
  hash_mu(params, mu, owf_input, SM4_BLOCK_SIZE, owf_output, SM4_BLOCK_SIZE, msg, msglen, lambda);
  SIG_TEND("verify.hash_mu", t_hash_mu_v);
  SIG_PRINT("[%s verify] hash_mu done\n", proto_name);

  uint8_t iv[IV_SIZE];
  SIG_TSTART(t_hash_iv);
  hash_iv(params, iv, dsignature_iv_pre(params, sig), lambda);
  SIG_TEND("verify.hash_iv", t_hash_iv);
  SIG_PRINT("[%s verify] hash_iv done\n", proto_name);

  SIG_TSTART(t_verify_alloc_vole);
  if (params->op->failed) return -1;
  uint8_t *q[160];

  q[0] = calloc(lambda_f, ell_hat_bytes);
  if (!q[0]) return -1;
  for (unsigned int i = 1; i < lambda_f; ++i) {
    q[i] = q[0] + i * ell_hat_bytes;
  }
  uint8_t hcom[64];

  SIG_TEND("verify.misc_alloc_vole", t_verify_alloc_vole);

  SIG_TSTART(t_vole_reconstruct);
  if (!vole_reconstruct(params, hcom, q, iv, dsignature_chall_3(params, sig),
                        dsignature_decom_i(params, sig), dsignature_c(params, sig, 0), ell_hat)) {
    free(q[0]); q[0] = NULL;


    SIG_TEND("verify.vole_reconstruct", t_vole_reconstruct);
    SIG_TEND("verify.total", t_verify_total);
    sm4th_timing_report("verify");
    return -1;
  }
  SIG_TEND("verify.vole_reconstruct", t_vole_reconstruct);
  SIG_PRINT("[%s verify] vole_reconstruct done\n", proto_name);

  SIG_TSTART(t_verify_alloc_chall1);
  uint8_t chall_1[108];

  SIG_TEND("verify.misc_alloc_chall1", t_verify_alloc_chall1);
  SIG_TSTART(t_chall1_v);
  hash_challenge_1(params, chall_1, mu, hcom, dsignature_c(params, sig, 0), iv, lambda, ell, tau);
  SIG_TEND("verify.hash_challenge_1.pseudoXOF_5lambda+64", t_chall1_v);
  SIG_PRINT("[%s verify] chall_1 done\n", proto_name);

  H2_context_t chall_2_ctx;
  SIG_TSTART(t_chall2_v);
  hash_challenge_2_init(params, &chall_2_ctx, chall_1, dsignature_u_tilde(params, sig), lambda_f);
  vole_hash_precomp_t vh_precomp;
  const int has_vh_precomp = vole_hash_precompute_init(&vh_precomp, chall_1, vh_x0_bits, lambda_f);
  if (!has_vh_precomp) { free(q[0]); return -1; }

  {
    const uint8_t* chall_3 = dsignature_chall_3(params, sig);
    uint8_t Q_tilde_batch[4u * utilde_bytes];
    uint8_t* Q_tilde0 = Q_tilde_batch + 0u * utilde_bytes;
    uint8_t* Q_tilde1 = Q_tilde_batch + 1u * utilde_bytes;
    uint8_t* Q_tilde2 = Q_tilde_batch + 2u * utilde_bytes;
    uint8_t* Q_tilde3 = Q_tilde_batch + 3u * utilde_bytes;
    const uint8_t* u_tilde = dsignature_u_tilde(params, sig);
    unsigned int i = 0;
    for (; i + 3 < lambda_f; i += 4) {
      vole_hash_4_precomp(Q_tilde0, Q_tilde1, Q_tilde2, Q_tilde3, &vh_precomp, q[i], q[i + 1],
                          q[i + 2], q[i + 3]);
      const uint8_t bits = chall3_get_bits4(chall_3, i, lambda_f);
      xor_u_tilde_masked_batch4(Q_tilde_batch, utilde_bytes, u_tilde, utilde_bytes, bits);
      hash_challenge_2_update_v_tilde_batch(&chall_2_ctx, Q_tilde_batch, 4u, lambda_f);
    }
    if (i + 1 < lambda_f) {
      vole_hash_2_precomp(Q_tilde0, Q_tilde1, &vh_precomp, q[i], q[i + 1]);
      const uint8_t bits = (uint8_t)(chall3_get_bits4(chall_3, i, lambda_f) & 0x03u);
      xor_u_tilde_masked_batch4(Q_tilde_batch, utilde_bytes, u_tilde, utilde_bytes, bits);
      hash_challenge_2_update_v_tilde_batch(&chall_2_ctx, Q_tilde_batch, 2u, lambda_f);
      i += 2;
    }
    if (i < lambda_f) {
      vole_hash_precomp(Q_tilde0, &vh_precomp, q[i]);
      const uint8_t bits = (uint8_t)(chall3_get_bits4(chall_3, i, lambda_f) & 0x01u);
      xor_u_tilde_masked_batch4(Q_tilde_batch, utilde_bytes, u_tilde, utilde_bytes, bits);
      hash_challenge_2_update_v_tilde(&chall_2_ctx, Q_tilde0, lambda_f);
    }
  }
  vole_hash_precompute_clear(&vh_precomp);

  SIG_TSTART(t_verify_alloc_chall2);
  uint8_t chall_2[68];

  SIG_TEND("verify.misc_alloc_chall2", t_verify_alloc_chall2);
  hash_challenge_2_finalize(params, chall_2, &chall_2_ctx, dsignature_d(params, sig), lambda_f, ell);
  SIG_TEND("verify.hash_challenge_2.pseudoXOF_3lambda+64", t_chall2_v);
  SIG_PRINT("[%s verify] chall_2 done\n", proto_name);

  const uint8_t* d = dsignature_d(params, sig);
  SIG_TSTART(t_verify_alloc_a0);
  uint8_t a0_tilde[20];

  SIG_TEND("verify.misc_alloc_a0", t_verify_alloc_a0);
  SIG_TSTART(t_sm4_verify);
  sm4_128_verifier(params, a0_tilde, d, q, owf_input, owf_output, chall_2,
                   dsignature_chall_3(params, sig), dsignature_a1_tilde(params, sig),
                   dsignature_a2_tilde(params, sig));
  SIG_TEND("verify.sm4_verify", t_sm4_verify);
  SIG_PRINT("[%s verify] sm4_verify done\n", proto_name);
  SIG_TSTART(t_verify_free_q);
  free(q[0]); q[0] = NULL;
  SIG_TEND("verify.misc_free_q", t_verify_free_q);

  SIG_TSTART(t_verify_alloc_chall3);
  uint8_t chall_3[20];

  SIG_TEND("verify.misc_alloc_chall3", t_verify_alloc_chall3);
  SIG_TSTART(t_hash_chall3);
  /* Include the independently reconstructed verifier a0. */
  hash_challenge_3(params, chall_3, chall_2, a0_tilde, dsignature_a1_tilde(params, sig),
                   dsignature_ctr(params, sig), lambda_f);
  SIG_TEND("verify.hash_challenge_3.pseudoXOF_lambda", t_hash_chall3);
  SIG_PRINT("[%s verify] chall_3 done\n", proto_name);

  int result = !params->op->failed && memcmp(chall_3, dsignature_chall_3(params, sig), lambda_f_bytes) == 0 ? 0 : -1;
  SIG_PRINT("[%s verify] end\n", proto_name);
  SIG_TSTART(t_verify_cleanup);


  SIG_TEND("verify.misc_cleanup", t_verify_cleanup);
  SIG_TEND("verify.total", t_verify_total);
  sm4th_timing_report("verify");
  return result;
}
