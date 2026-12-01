# ---- NGCC_CTL (128) ----
if(PQC_WITH_NGCC_CTL)
    pqc_add_variants(pqc_ngcc_ctl
        SOURCES alg/ngcc_ctl/ctl.c
            alg/ngcc_ctl/reference/keygen.c
            alg/ngcc_ctl/reference/codec.c
            alg/ngcc_ctl/reference/encoding.c
            alg/ngcc_ctl/reference/fft.c
            alg/ngcc_ctl/reference/fnr.c
            alg/ngcc_ctl/reference/kem257.c
            alg/ngcc_ctl/reference/finish769.c
            alg/ngcc_ctl/reference/modqp.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
