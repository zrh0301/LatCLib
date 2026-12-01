# ---- NGCC: TSUOV (round-1 signature candidate, multivariate over GF(31)) ----

if(PQC_WITH_NGCC_TSUOV)
    set(pqc_tsuov_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_tsuov/reference")
    set(pqc_tsuov_namespace
        "${PROJECT_SOURCE_DIR}/alg/ngcc_tsuov/namespace.h")

    pqc_add_variants(pqc_ngcc_tsuov
        SOURCES
            "${pqc_tsuov_ref}/tsuov_core.c"
            "${pqc_tsuov_ref}/mgf.c"
            "${pqc_tsuov_ref}/SIG_AlgorithmInstance.c"
            alg/ngcc_tsuov/adapter.c
        INCLUDES
            "${pqc_tsuov_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
            "$<BUILD_INTERFACE:${pqc_tsuov_ref}>"
        DEFINITIONS TSUOV_VARIANT=${PQC_NGCC_TSUOV_PARAM}
        COMPILE_OPTIONS -Wno-unused-parameter -Wno-unused-variable
            -include "${pqc_tsuov_namespace}"
        DEPENDS pqc)
endif()
