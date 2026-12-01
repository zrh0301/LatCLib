# ---- NGCC: MAMBA-Frost-128 (unstructured LWQ KEM) ----

if(PQC_WITH_NGCC_FROST)
    pqc_add_variants(pqc_ngcc_frost
        SOURCES alg/ngcc_frost/frost.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_frost"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
