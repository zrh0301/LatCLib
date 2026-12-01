# ---- MAYO ----

if(PQC_WITH_MAYO)
    set(pqc_mayo_dir "${PROJECT_SOURCE_DIR}/alg/mayo/common")
    set(pqc_mayo_sources
        "${pqc_mayo_dir}/mayo.c"
        "${pqc_mayo_dir}/params.c"
        "${pqc_mayo_dir}/arithmetic.c"
        "${pqc_mayo_dir}/common/aes_c.c"
        "${pqc_mayo_dir}/common/aes128ctr.c"
        "${pqc_mayo_dir}/common/aes_neon.c"
        "${pqc_mayo_dir}/common/fips202.c"
        "${pqc_mayo_dir}/common/mem.c"
        alg/mayo/adapter.c
        alg/mayo/randombytes.c)

    set(pqc_mayo_includes
        "${PROJECT_SOURCE_DIR}/alg/mayo/include"
        "${pqc_mayo_dir}"
        "${pqc_mayo_dir}/common"
        "${pqc_mayo_dir}/generic")
    set(pqc_mayo_definitions
        MAYO_VARIANT=MAYO_${PQC_MAYO_VARIANT}
        randombytes=pqc_mayo_randombytes)
    set(pqc_mayo_flags "")

    if(PQC_BACKEND_EFFECTIVE MATCHES "^(AVX2|GFNI)$")
        list(APPEND pqc_mayo_includes "${pqc_mayo_dir}/AVX2")
        list(APPEND pqc_mayo_definitions MAYO_AVX MAYO_BUILD_TYPE_AVX2)
        list(APPEND pqc_mayo_flags -mavx2)
        if(PQC_BACKEND_EFFECTIVE STREQUAL "GFNI")
            list(APPEND pqc_mayo_flags -mgfni)
            list(APPEND pqc_mayo_definitions
                MAYO_GF16_MATVEC MAYO_GF16_GFNI MAYO_GF16_GFNI_MULTAB
                MAYO_GF16_GFNI_CROSS_ROW MAYO_FUSED_SIGN_M MAYO_PACKED_SIGN_P
                MAYO_INPLACE_UNPACK MAYO_VECTOR_UNPACK)
        endif()
    elseif(PQC_BACKEND_EFFECTIVE STREQUAL "NEON")
        list(APPEND pqc_mayo_includes "${pqc_mayo_dir}/neon")
        list(APPEND pqc_mayo_definitions MAYO_NEON MAYO_BUILD_TYPE_NEON)
        list(APPEND pqc_mayo_flags -march=armv8-a+crypto)
    else()
        message(FATAL_ERROR "Unknown PQC_BACKEND=${PQC_BACKEND_EFFECTIVE}")
    endif()

    pqc_add_variants(pqc_mayo
        SOURCES ${pqc_mayo_sources}
        INCLUDES ${pqc_mayo_includes}
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEFINITIONS ${pqc_mayo_definitions}
        COMPILE_OPTIONS ${pqc_mayo_flags}
            -include "${PROJECT_SOURCE_DIR}/alg/mayo/namespace.h"
        DEPENDS pqc)
endif()
