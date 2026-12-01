# ---- NGCC_CRETAKE (PLAC512Star-fixed) ----
if(PQC_WITH_NGCC_CRETAKE)
    pqc_add_variants(pqc_ngcc_cretake
        SOURCES alg/ngcc_cretake/protocol.c
            alg/ngcc_cretake/session.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
