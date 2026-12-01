# ---- NGCC_TRIQ_KEM (128) ----
if(PQC_WITH_NGCC_TRIQ_KEM)
    pqc_add_variants(pqc_ngcc_triq_kem
        SOURCES alg/ngcc_triq_kem/kem.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
