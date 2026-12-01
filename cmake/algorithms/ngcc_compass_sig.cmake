# ---- NGCC_COMPASS_SIG (128) ----
if(PQC_WITH_NGCC_COMPASS_SIG)
    pqc_add_variants(pqc_ngcc_compass_sig
        SOURCES alg/ngcc_compass_sig/adapter.c
            alg/ngcc_compass_sig/reference/ntt.c
            alg/ngcc_compass_sig/reference/packing.c
            alg/ngcc_compass_sig/reference/poly.c
            alg/ngcc_compass_sig/reference/polyvec.c
            alg/ngcc_compass_sig/reference/reduce.c
            alg/ngcc_compass_sig/reference/rounding.c
            alg/ngcc_compass_sig/reference/sign.c
            alg/ngcc_compass_sig/reference/symmetric-shake.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_compass_sig" "${PROJECT_SOURCE_DIR}/alg/ngcc_compass_sig/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
    target_compile_options(pqc_ngcc_compass_sig_obj PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_compass_sig/namespace.h")
endif()
