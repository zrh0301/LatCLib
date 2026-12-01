# ---- NGCC_CEDRUS_C (160f-fixed) ----
if(PQC_WITH_NGCC_CEDRUS_C)
    pqc_add_variants(pqc_ngcc_cedrus_c
        SOURCES alg/ngcc_cedrus_c/adapter.c
            alg/ngcc_cedrus_c/reference/address.c
            alg/ngcc_cedrus_c/reference/counters.c
            alg/ngcc_cedrus_c/reference/fors.c
            alg/ngcc_cedrus_c/reference/hash_sm3.c
            alg/ngcc_cedrus_c/reference/merkle.c
            alg/ngcc_cedrus_c/reference/sign.c
            alg/ngcc_cedrus_c/reference/thash_sm3_simple.c
            alg/ngcc_cedrus_c/reference/utils.c
            alg/ngcc_cedrus_c/reference/utilsx1.c
            alg/ngcc_cedrus_c/reference/wots.c
            alg/ngcc_cedrus_c/reference/wotsx1.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_c" "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_c/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
    target_compile_options(pqc_ngcc_cedrus_c_obj PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_c/namespace.h")
endif()
