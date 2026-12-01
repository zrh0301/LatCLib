#include "params.h"
#include "compat.h"

#include <assert.h>
#include <stdint.h>

static const params_t sm4th_params_d3_f_g = {
    .lambda = 128,
    .lambda_q = 80,
    .lambda_f = 160,
    .lambda_iv = 256,
    .lambda_prg = 256,
    .owf_block_bits = SM4_OWF_BLOCK_BITS,
    .prg_block_bits = PRG_BLOCK_BITS,
    .ell = 1808,
    .ske = 128,
    .senc = 128,
    .r = 32,
    .lke = 1024,
    .lenc = 784,
    .tau = 21,
    .w_grind = 8,
    .t_open = 138,
    .n_leaf = 2,
    .use_em_bavc = true,
    .deg = 3,
    .k = 8,
    .tau0 = 16,
    .tau1 = 5,
    .L = 3328,
    .sig_size = 11864,
    .lambda_bytes = 128 / 8,
    .lambda_q_bytes = 80 / 8,
    .lambda_f_bytes = 160 / 8,
    .lambda_iv_bytes = 256 / 8,
    .lambda_prg_bytes = 256 / 8,
    .owf_block_bytes = SM4_OWF_BLOCK_BYTES,
    .prg_block_bytes = PRG_BLOCK_BYTES,
    .iv_bytes = IV_SIZE,
    .ell_bytes = 1808 / 8,
    .ell_hat_bits = 1808 + 3 * 160 + UNIVERSAL_HASH_B_BITS,
    .ell_hat_bytes = (1808 + 3 * 160 + UNIVERSAL_HASH_B_BITS) / 8,
    .utilde_bytes = (160 / 8) + UNIVERSAL_HASH_B,
};

const params_t* sm4th_params_d3_f(void) { return &sm4th_params_d3_f_g; }

unsigned int compute_sig_size(const params_t* params) {
  const unsigned int prg_lambda_bytes = params->lambda_prg_bytes;
  const unsigned int lambda_f_bytes = params->lambda_f_bytes;
  const unsigned int ell_hat_bytes = params->ell_hat_bytes;
  const unsigned int ell_bytes = params->ell_bytes;
  const unsigned int utilde_bytes = params->utilde_bytes;
  const unsigned int tau = params->tau;
  const unsigned int t_open = params->t_open;
  const unsigned int n_leaf = params->n_leaf;

  const unsigned int A = (tau - 1) * ell_hat_bytes;
  const unsigned int B = utilde_bytes;
  const unsigned int C = ell_bytes;
  const unsigned int D = lambda_f_bytes * (params->deg - 1);
  const unsigned int E = (n_leaf * prg_lambda_bytes) * tau + t_open * prg_lambda_bytes;
  const unsigned int F = lambda_f_bytes;
  const unsigned int G = params->lambda_iv_bytes;
  const unsigned int H = (unsigned int)sizeof(uint32_t);

  return A + B + C + D + E + F + G + H;
}
