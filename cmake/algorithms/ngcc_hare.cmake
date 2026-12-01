# ---- NGCC_HARE (128) ----
if(PQC_WITH_NGCC_HARE)
    pqc_add_variants(pqc_ngcc_hare
        SOURCES alg/ngcc_hare/hare.c
            alg/ngcc_hare/pke.c
            alg/ngcc_hare/symmetric.c
            alg/ngcc_hare/code.c
            alg/ngcc_hare/compression.c
            alg/ngcc_hare/reed_muller.c
            alg/ngcc_hare/reed_solomon.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
