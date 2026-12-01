# ---- NGCC_GREATWALL (192f-SHAKE256) ----
if(PQC_WITH_NGCC_GREATWALL)
    pqc_add_variants(pqc_ngcc_greatwall
        SOURCES alg/ngcc_greatwall/adapter.c
            alg/ngcc_greatwall/reference/faest.c
            alg/ngcc_greatwall/reference/owf_proof.c
            alg/ngcc_greatwall/reference/polynomials.c
            alg/ngcc_greatwall/reference/quicksilver.c
            alg/ngcc_greatwall/reference/small_vole.c
            alg/ngcc_greatwall/reference/transpose.c
            alg/ngcc_greatwall/reference/vector_com.c
            alg/ngcc_greatwall/reference/vole_check.c
            alg/ngcc_greatwall/reference/vole_commit.c
            alg/ngcc_greatwall/reference/greatwall-192-matrix.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall" "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc pqc_gf)
    target_compile_options(pqc_ngcc_greatwall_obj PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall/namespace.h")
endif()
