# ---- NGCC_POLARLAC (512-Star-fixed) ----
if(PQC_WITH_NGCC_POLARLAC)
    pqc_add_variants(pqc_ngcc_polarlac
        SOURCES alg/ngcc_polarlac/kem.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
