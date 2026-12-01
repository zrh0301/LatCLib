# ---- NGCC_TRIQ_KEX (128) ----
if(PQC_WITH_NGCC_TRIQ_KEX)
    pqc_add_variants(pqc_ngcc_triq_kex
        SOURCES alg/ngcc_triq_kex/protocol.c
            alg/ngcc_triq_kex/session.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
