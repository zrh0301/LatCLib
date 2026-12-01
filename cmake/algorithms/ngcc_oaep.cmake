# ---- NGCC_OAEP (128) ----
if(PQC_WITH_NGCC_OAEP)
    pqc_add_variants(pqc_ngcc_oaep
        SOURCES alg/ngcc_oaep/oaep.c
            alg/ngcc_oaep/poly.c
            alg/ngcc_oaep/symmetric.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
