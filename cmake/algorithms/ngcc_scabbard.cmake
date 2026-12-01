# ---- NGCC_SCABBARD (128-fixed) ----
if(PQC_WITH_NGCC_SCABBARD)
    pqc_add_variants(pqc_ngcc_scabbard
        SOURCES alg/ngcc_scabbard/kem.c
            alg/ngcc_scabbard/pke.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
