# ---- NGCC_RUDRAKSH (128-I) ----
if(PQC_WITH_NGCC_RUDRAKSH)
    pqc_add_variants(pqc_ngcc_rudraksh
        SOURCES alg/ngcc_rudraksh/kem.c
            alg/ngcc_rudraksh/pke.c
            alg/ngcc_rudraksh/reference/poly.c
            alg/ngcc_rudraksh/reference/polyvec.c
            alg/ngcc_rudraksh/reference/reduce.c
            alg/ngcc_rudraksh/reference/minal.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_rudraksh" "${PROJECT_SOURCE_DIR}/alg/ngcc_rudraksh/reference"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
