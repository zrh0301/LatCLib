# ---- NGCC_CHINITH (sm4th-d3-128f-tight-v0.0.2) ----
if(PQC_WITH_NGCC_CHINITH)
    pqc_add_variants(pqc_ngcc_chinith
        SOURCES alg/ngcc_chinith/adapter.c
            alg/ngcc_chinith/reference/bavc.c
            alg/ngcc_chinith/reference/compat.c
            alg/ngcc_chinith/reference/fields.c
            alg/ngcc_chinith/reference/owf.c
            alg/ngcc_chinith/reference/params.c
            alg/ngcc_chinith/reference/prg.c
            alg/ngcc_chinith/reference/random_oracle.c
            alg/ngcc_chinith/reference/sig_impl.c
            alg/ngcc_chinith/reference/sm4_witness.c
            alg/ngcc_chinith/reference/sm4th_d3_128f_tight.c
            alg/ngcc_chinith/reference/sm4th_sm4_128.c
            alg/ngcc_chinith/reference/universal_hashing.c
            alg/ngcc_chinith/reference/utils.c
            alg/ngcc_chinith/reference/utils_ballet/Ballet256256_coreE.c
            alg/ngcc_chinith/reference/utils_sm4/sm4_affine.c
            alg/ngcc_chinith/reference/utils_sm4/sm4_core.c
            alg/ngcc_chinith/reference/utils_sm4/sm4_ecb.c
            alg/ngcc_chinith/reference/utils_sm4/sm4_sbox.c
            alg/ngcc_chinith/reference/vole.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith" "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith/reference" "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith/reference/utils_sm4" "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith/reference/utils_ballet"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc pqc_gf)
    target_compile_definitions(pqc_ngcc_chinith_obj PRIVATE USE_BALLET=1 HAVE_BALLET_CORE=1 REF_USE_LOOKUP_TABLES=0)
    target_compile_options(pqc_ngcc_chinith_obj PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith/namespace.h")
endif()
