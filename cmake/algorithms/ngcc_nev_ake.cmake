# ---- NGCC_NEV_AKE (R1) ----
if(PQC_WITH_NGCC_NEV_AKE)
    pqc_add_variants(pqc_ngcc_nev_ake
        SOURCES alg/ngcc_nev_ake/nev_ake.c
            alg/ngcc_nev_ake/protocol.c
            alg/ngcc_nev_ake/reference/poly.c
            alg/ngcc_nev_ake/reference/ntt.c
            alg/ngcc_nev_ake/reference/pack.c
            alg/ngcc_nev_ake/reference/sample.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
