# ---- NGCC: DTRU-Light (q=769, n=512 NTRU KEM) ----

if(PQC_WITH_NGCC_DTRULIGHT)
    set(pqc_dtrulight_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_dtrulight/reference")
    pqc_add_variants(pqc_ngcc_dtrulight
        SOURCES alg/ngcc_dtrulight/dtrulight.c
            "${pqc_dtrulight_ref}/dtru.c"
            "${pqc_dtrulight_ref}/poly.c"
            "${pqc_dtrulight_ref}/pack.c"
            "${pqc_dtrulight_ref}/ntt.c"
            "${pqc_dtrulight_ref}/inverse.c"
            "${pqc_dtrulight_ref}/reduce.c"
            "${pqc_dtrulight_ref}/coding.c"
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_dtrulight" "${pqc_dtrulight_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
