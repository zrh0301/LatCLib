# ---- NGCC_LORE (1) ----
if(PQC_WITH_NGCC_LORE)
    pqc_add_variants(pqc_ngcc_lore
        SOURCES alg/ngcc_lore/lore.c
            alg/ngcc_lore/pke.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_lore"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
