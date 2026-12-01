# ---- NGCC: NTRE-128 (NTRU KEM with explicit rejection) ----

if(PQC_WITH_NGCC_NTRE)
    set(pqc_ntre_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_ntre/reference")
    pqc_add_variants(pqc_ngcc_ntre
        SOURCES
            alg/ngcc_ntre/adapter.c
            "${pqc_ntre_ref}/poly.c"
            "${pqc_ntre_ref}/ntt.c"
            "${pqc_ntre_ref}/symmetric.c"
        INCLUDES "${pqc_ntre_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
