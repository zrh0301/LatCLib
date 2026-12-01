# ---- NGCC_QUBE (128) ----
if(PQC_WITH_NGCC_QUBE)
    pqc_add_variants(pqc_ngcc_qube
        SOURCES alg/ngcc_qube/qube.c
            alg/ngcc_qube/pke.c
            alg/ngcc_qube/symmetric.c
            alg/ngcc_qube/code.c
            alg/ngcc_qube/reed_solomon.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
