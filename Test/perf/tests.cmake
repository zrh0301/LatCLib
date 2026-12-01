# Included from Test/CMakeLists.txt; paths remain relative to Test/.

# ---- Operator performance ----

pqc_add_test_executable(operator_performance
    SOURCES perf/test_operator_perf.c LIBS ${PQC_LINK_pqc})

set(PQC_OPERATOR_PERF_CASES
    gf16_add gf16_sub gf16_mul gf16_inv
    gf256_11d_mul gf256_11d_sqr gf256_11d_inv
    gf16_matrix_mul_4 gf16_matrix_mul_16 gf16_matrix_mul_add_4
    gf16_matrix_det_4 gf16_matrix_det_5
    gf256_dot_256 gf256_solve_16 gf256_inv_16 gf256_matvec_16 gf256_quadratic_16
    gf_byte_upper_16 gf_byte_batch_upper_16
    gf16_composite_mul gf256_composite_mul gf16_composite_inv gf256_composite_inv
    gf31_add gf31_mul gf31_inv
    gf31_vector_add_64 gf31_vector_dot_64
    gf31_t2_matrix_mul_4 gf31_t2_matvec_4
    mod_pow2_1024 mod_pow2_round_1024
    gf16_composite_madd_256 gf256_composite_madd_256
    gf16_composite_solve_16 gf16_composite_triangular_16 gf16_composite_matvec_16
    gf16_composite_batch_16 gf256_composite_quad_16
    u256_mod_add u256_mul_div_u32 bytes_be_64
    merkle_treehash_h4 merkle_root_path_h4 merkle_auth_nodes_13
    merkle_build_13 merkle_root_proof_13
    u256_binomial_4721_27 combination_unrank_128_16 u256_reduce_bytes_4
    fp32_add fp32_sub fp32_mul fp32_mont_reduce fp32_inv
    fp16_mont_reduce fp16_barrett_reduce fp16_caddq2
    poly16_add_512 poly16_barrett_512 poly16_tomont_512
    cbd_eta5_512 cbd_eta6_512
    poly16_encode_512 poly16_compress_512 poly16_rej_uniform12_512
    poly16_repeat_encode_512 poly16_repeat_decode_512
    ntt16_128 ntt16_blocks_512 ntt16_product_512
    q4171_montgomery q4171_barrett q4171_ntt_512 q4171_invntt_512
    q4171_pointwise_512 q4171_chknorm_512
    ct_equal_32 ct_select_32
    poly_add_256 poly_sub_256 poly_reduce_256 poly_ntt_256
    poly_invntt_256 poly_mul_ntt_256
    polyvec_add_4 polyvec_ntt_4 polyvec_inner_4 polyvec_matrix_4
    sample_cbd_256 randombytes_168 sha3_256_168)

foreach(operator_case IN LISTS PQC_OPERATOR_PERF_CASES)
    pqc_add_perf_case(operator_${operator_case}_performance
        operator_performance ${operator_case})
endforeach()
