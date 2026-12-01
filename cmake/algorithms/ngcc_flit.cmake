# ---- NGCC: FLIT128 (SM3 reference profile) ----
if(PQC_WITH_NGCC_FLIT)
    set(pqc_flit_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_flit/reference")
    pqc_add_variants(pqc_ngcc_flit
        SOURCES alg/ngcc_flit/flit.c
            "${pqc_flit_ref}/poly.c" "${pqc_flit_ref}/decode.c"
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_flit" "${pqc_flit_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
