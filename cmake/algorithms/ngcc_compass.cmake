# ---- NGCC_COMPASS (128) ----
if(PQC_WITH_NGCC_COMPASS)
    pqc_add_variants(pqc_ngcc_compass
        SOURCES alg/ngcc_compass/compass.c
            alg/ngcc_compass/pke.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_compass"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
