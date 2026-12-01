# ---- SNOVA R3 ----

if(PQC_WITH_SNOVA_R3)
    set(pqc_r3_opt 10)
    if(PQC_BACKEND_EFFECTIVE MATCHES "^(AVX2|GFNI)$")
        set(pqc_r3_dir "${PROJECT_SOURCE_DIR}/alg/snova_r3/optimized/native")
        set(pqc_r3_core "${pqc_r3_dir}/snova_avx2_16.c")
        set(pqc_r3_flags -mavx2)
        set(pqc_r3_opt 20)
        if(PQC_BACKEND_EFFECTIVE STREQUAL "GFNI")
            list(APPEND pqc_r3_flags -mgfni)
        endif()
    elseif(PQC_BACKEND_EFFECTIVE STREQUAL "NEON")
        set(pqc_r3_dir "${PROJECT_SOURCE_DIR}/alg/snova_r3/optimized/armv8")
        set(pqc_r3_core "${pqc_r3_dir}/snova_opt_16.c")
        set(pqc_r3_flags -march=armv8-a+crypto)
    else()
        message(FATAL_ERROR "Unknown PQC_BACKEND=${PQC_BACKEND_EFFECTIVE}")
    endif()

    pqc_add_variants(pqc_snova_r3
        SOURCES
            ${pqc_r3_core}
            "${pqc_r3_dir}/symmetric.c"
            "${pqc_r3_dir}/sign.c"
            alg/snova_r3/adapter.c
        INCLUDES "${pqc_r3_dir}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
            "$<BUILD_INTERFACE:${pqc_r3_dir}>"
        PUBLIC_DEFINITIONS SNOVA_OPT=${pqc_r3_opt}
        COMPILE_OPTIONS ${pqc_r3_flags}
        DEPENDS pqc)
endif()
