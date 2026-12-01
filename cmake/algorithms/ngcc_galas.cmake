# ---- NGCC_GALAS (160F-reference) ----
if(PQC_WITH_NGCC_GALAS)
    pqc_add_variants(pqc_ngcc_galas
        SOURCES alg/ngcc_galas/adapter.c
            alg/ngcc_galas/reference/bavc.c
            alg/ngcc_galas/reference/bf.c
            alg/ngcc_galas/reference/challenge.c
            alg/ngcc_galas/reference/gf2n.c
            alg/ngcc_galas/reference/instances.c
            alg/ngcc_galas/reference/owf.c
            alg/ngcc_galas/reference/qs_full_constraints.c
            alg/ngcc_galas/reference/qs_proof_ref.c
            alg/ngcc_galas/reference/random_oracle.c
            alg/ngcc_galas/reference/SIG_AlgorithmInstance.c
            alg/ngcc_galas/reference/sign_helpers.c
            alg/ngcc_galas/reference/vole.c
            alg/ngcc_galas/reference/vole_check_ref.c
            alg/ngcc_galas/reference/xof.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_galas" "${PROJECT_SOURCE_DIR}/alg/ngcc_galas/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc pqc_gf)
    target_compile_definitions(pqc_ngcc_galas_obj PRIVATE GALAS_INSTANCE=GALAS_160F)
    target_compile_options(pqc_ngcc_galas_obj PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_galas/namespace.h")
endif()
