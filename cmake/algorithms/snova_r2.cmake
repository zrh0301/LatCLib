# ---- SNOVA R2 ----

if(PQC_WITH_SNOVA_R2)
    if(PQC_SNOVA_R2_BACKEND_EFFECTIVE STREQUAL "AVX2")
        set(pqc_r2_dir "${PROJECT_SOURCE_DIR}/alg/snova_r2/optimized/x86")
        set(pqc_r2_flags -mavx2)
    elseif(PQC_SNOVA_R2_BACKEND_EFFECTIVE STREQUAL "NEON")
        set(pqc_r2_dir "${PROJECT_SOURCE_DIR}/alg/snova_r2/optimized/armv8")
        set(pqc_r2_flags -march=armv8-a+crypto)
    else()
        message(FATAL_ERROR
            "Unknown SNOVA R2 backend ${PQC_SNOVA_R2_BACKEND_EFFECTIVE}")
    endif()

    set(pqc_r2_sources
        "${pqc_r2_dir}/snova.c"
        "${pqc_r2_dir}/snova_vecops.c"
        "${pqc_r2_dir}/snova_transform.c"
        "${pqc_r2_dir}/snova_public_layout.c"
        "${pqc_r2_dir}/aes_armv8_crypto.c"
        "${pqc_r2_dir}/symmetric.c"
        alg/snova_r2/adapter.c
        alg/snova_r2/randombytes.c)

    pqc_add_variants(pqc_snova_r2
        SOURCES ${pqc_r2_sources}
        INCLUDES "${pqc_r2_dir}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEFINITIONS
            SNOVA_v=24 SNOVA_o=5 SNOVA_q=16 SNOVA_l=4 AESCTR
            SNOVA_OPT=_avx2 SNOVA_OFFICIAL_API_ULL SNOVA_BENCH_OWN_RANDOMBYTES
            SNOVA_VERIFY_DIRECT_MTK2=1 SNOVA_VERIFY_VTL=0
            SNOVA_VERIFY_DIRECT_OFFICIAL=0 SNOVA_VTL_MULTTAB_LOOKUP=1
            randombytes=pqc_snova_r2_randombytes
            crypto_sign=pqc_r2_crypto_sign
            crypto_sign_keypair=pqc_r2_crypto_sign_keypair
            crypto_sign_open=pqc_r2_crypto_sign_open
        COMPILE_OPTIONS ${pqc_r2_flags}
            -include "${PROJECT_SOURCE_DIR}/alg/snova_r2/namespace.h"
        DEPENDS pqc)
endif()
