# ---- NGCC_CEDRUS_ALPHA (160f-fixed) ----
if(PQC_WITH_NGCC_CEDRUS_ALPHA)
    pqc_add_variants(pqc_ngcc_cedrus_alpha
        SOURCES alg/ngcc_cedrus_alpha/adapter.c
            alg/ngcc_cedrus_alpha/reference/address.c
            alg/ngcc_cedrus_alpha/reference/encoding.c
            alg/ngcc_cedrus_alpha/reference/fors.c
            alg/ngcc_cedrus_alpha/reference/hash_sm3.c
            alg/ngcc_cedrus_alpha/reference/merkle.c
            alg/ngcc_cedrus_alpha/reference/sign.c
            alg/ngcc_cedrus_alpha/reference/thash_sm3_simple.c
            alg/ngcc_cedrus_alpha/reference/utils.c
            alg/ngcc_cedrus_alpha/reference/utilsx1.c
            alg/ngcc_cedrus_alpha/reference/wots.c
            alg/ngcc_cedrus_alpha/reference/wotsx1.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_alpha" "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_alpha/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
    target_compile_options(pqc_ngcc_cedrus_alpha_obj PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_alpha/namespace.h")
endif()
