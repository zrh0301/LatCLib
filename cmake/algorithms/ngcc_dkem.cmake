# ---- NGCC_DKEM (128) ----
if(PQC_WITH_NGCC_DKEM)
    pqc_add_variants(pqc_ngcc_dkem
        SOURCES alg/ngcc_dkem/dkem.c
            alg/ngcc_dkem/pke.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
