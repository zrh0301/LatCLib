# Included from Test/CMakeLists.txt; paths remain relative to Test/.

pqc_add_test(operator_ring64513_correctness SOURCES poly/test_ring64513.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ring1409_correctness SOURCES poly/test_ring1409.c LIBS ${PQC_LINK_pqc})

# Test and benchmark registration.

# ---- Operator correctness ----

pqc_add_test(operator_fp127_correctness SOURCES field/test_fp127.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_ring257_correctness SOURCES poly/test_ring257.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_gf2x_correctness
    SOURCES poly/test_gf2x.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ring769_correctness
    SOURCES poly/test_ring769.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_fp32_correctness
    SOURCES field/test_fp32.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_fp16_correctness
    SOURCES field/test_fp16.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_gf16_correctness
    SOURCES field/test_gf16.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_gf256_11d_correctness
    SOURCES field/test_gf256_11d.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_context_correctness
    SOURCES algebra/test_contexts.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_poly_correctness
    SOURCES poly/test_poly.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_poly16_correctness
    SOURCES poly/test_poly16.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ntt_correctness
    SOURCES ntt/test_ntt.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ntt64_correctness SOURCES ntt/test_ntt64.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_poly_pow2_correctness SOURCES poly/test_pow2.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ntt16_correctness
    SOURCES ntt/test_ntt16.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ring4171_correctness
    SOURCES poly/test_ring4171.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_hash_correctness
    SOURCES hash/test_hash.c hash/cases.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_sm3_correctness
    SOURCES hash/test_sm3.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_gf_vectors_correctness
    SOURCES field/test_gf_vectors.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_gf31_correctness
    SOURCES field/test_gf31.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_mod_pow2_correctness
    SOURCES field/test_mod_pow2.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_ngcc_gf_correctness
    SOURCES field/test_ngcc_gf.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_u256_correctness
    SOURCES util/test_u256.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_poly16_pack_correctness
    SOURCES poly/test_poly16_pack.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_merkle_correctness
    SOURCES tree/test_merkle.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_combinatorics_correctness
    SOURCES util/test_combinatorics.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ct_correctness
    SOURCES util/test_ct.c LIBS ${PQC_LINK_pqc})

if(PQC_STLIB)
    pqc_add_test(operator_aes_noalloc_correctness
        SOURCES test_aes_noalloc.c LIBS ${PQC_LINK_pqc})
    target_link_options(operator_aes_noalloc_correctness PRIVATE -Wl,--wrap=malloc)
endif()

pqc_add_test(operator_bits_correctness
    SOURCES util/test_bits.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_gf2ext_correctness SOURCES field/test_gf2ext.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_gf256_1f5_correctness SOURCES field/test_gf256_1f5.c LIBS ${PQC_LINK_pqc_gf})

# Opt-in regression uses read-only anonymous zero pages to test large updates.
if(PQC_LONG_TESTS AND UNIX)
    pqc_add_test(operator_sm3_large_correctness SOURCES hash/test_sm3_large.c LIBS ${PQC_LINK_pqc} TIMEOUT 600 LABELS long)
    set_tests_properties(operator_sm3_large_correctness PROPERTIES SKIP_RETURN_CODE 77)
endif()

pqc_add_test(operator_reed_muller_correctness SOURCES code/test_reed_muller.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_gf256_11d_fft_correctness SOURCES gf/test_gf256_11d_fft.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_poly_pow264_correctness SOURCES poly/test_pow264.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ring7129_correctness SOURCES poly/test_ring7129.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_ring769_1024_correctness SOURCES poly/test_ring769_1024.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_gf2ext_inverse_correctness SOURCES field/test_gf2ext_inverse.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_ntt256_interleaved_correctness SOURCES ntt/test_ntt256_interleaved.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_bch_t2_correctness SOURCES code/test_bch_t2.c LIBS ${PQC_LINK_pqc} TIMEOUT 600)

pqc_add_test(operator_gf2ext197_correctness SOURCES field/test_gf2ext197.c LIBS ${PQC_LINK_pqc_gf})

pqc_add_test(operator_gf2x_mul64_correctness SOURCES poly/test_gf2x_mul64.c LIBS ${PQC_LINK_pqc})

pqc_add_test(operator_aes192_correctness SOURCES enc/test_aes192.c LIBS ${PQC_LINK_pqc})
