# ---- NGCC_NEV (R1) ----
if(PQC_WITH_NGCC_NEV)
    pqc_add_variants(pqc_ngcc_nev
        SOURCES alg/ngcc_nev/nev.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
