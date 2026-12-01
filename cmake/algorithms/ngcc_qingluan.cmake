# ---- NGCC_QINGLUAN (128) ----
if(PQC_WITH_NGCC_QINGLUAN)
    pqc_add_variants(pqc_ngcc_qingluan
        SOURCES alg/ngcc_qingluan/adapter.c
            alg/ngcc_qingluan/reference/fq_arith.c
            alg/ngcc_qingluan/reference/restr.c
            alg/ngcc_qingluan/reference/rsdp.c
            alg/ngcc_qingluan/reference/mpc.c
            alg/ngcc_qingluan/reference/keygen.c
            alg/ngcc_qingluan/reference/sign.c
            alg/ngcc_qingluan/reference/verify.c
            alg/ngcc_qingluan/reference/hash.c
            alg/ngcc_qingluan/reference/utils.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_qingluan" "${PROJECT_SOURCE_DIR}/alg/ngcc_qingluan/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
    target_compile_options(pqc_ngcc_qingluan_obj PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_qingluan/namespace.h")
endif()
