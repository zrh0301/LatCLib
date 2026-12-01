# ---- NGCC: Mito-1-128 (non-erasure code-based KEM) ----
if(PQC_WITH_NGCC_MITO)
    set(pqc_mito_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_mito/reference")
    pqc_add_variants(pqc_ngcc_mito
        SOURCES alg/ngcc_mito/adapter.c
            "${pqc_mito_ref}/code.c"
            "${pqc_mito_ref}/fft.c"
            "${pqc_mito_ref}/gf2x.c"
            "${pqc_mito_ref}/mito_pke.c"
            "${pqc_mito_ref}/parsing.c"
            "${pqc_mito_ref}/reed_muller.c"
            "${pqc_mito_ref}/reed_solomon.c"
            "${pqc_mito_ref}/symmetric.c"
            "${pqc_mito_ref}/vector.c"
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_mito" "${pqc_mito_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        COMPILE_OPTIONS -include "${PROJECT_SOURCE_DIR}/alg/ngcc_mito/namespace.h"
        DEPENDS pqc pqc_gf)
endif()
