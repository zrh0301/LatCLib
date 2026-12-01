# ---- NGCC_ZEN (128) ----
if(PQC_WITH_NGCC_ZEN)
    pqc_add_variants(pqc_ngcc_zen
        SOURCES alg/ngcc_zen/zen.c
            alg/ngcc_zen/reference/poly.c
            alg/ngcc_zen/reference/sample.c
            alg/ngcc_zen/reference/ntt.c
            alg/ngcc_zen/reference/pke.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_zen/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
