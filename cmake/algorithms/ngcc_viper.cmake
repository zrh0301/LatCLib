# ---- NGCC_VIPER (128) ----
if(PQC_WITH_NGCC_VIPER)
    pqc_add_variants(pqc_ngcc_viper
        SOURCES alg/ngcc_viper/viper.c
            alg/ngcc_viper/pke.c
            alg/ngcc_viper/e8.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
