# ---- NGCC: BW-KEM C128 (module-LWE with Barnes-Wall coding) ----

if(PQC_WITH_NGCC_BWKEM)
    set(pqc_bwkem_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_bwkem/reference")
    pqc_add_variants(pqc_ngcc_bwkem
        SOURCES
            alg/ngcc_bwkem/adapter.c
        INCLUDES "${pqc_bwkem_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
