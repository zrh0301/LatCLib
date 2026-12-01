# ---- MQOM ----

if(PQC_WITH_MQOM)
    if(PQC_BACKEND_EFFECTIVE MATCHES "^(AVX2|GFNI)$")
        set(pqc_mqom_dir "${PROJECT_SOURCE_DIR}/alg/mqom/optimized/x86")
        set(pqc_mqom_flags -mavx2)
        if(PQC_BACKEND_EFFECTIVE STREQUAL "GFNI")
            list(APPEND pqc_mqom_flags -mgfni)
        endif()
    elseif(PQC_BACKEND_EFFECTIVE STREQUAL "NEON")
        set(pqc_mqom_dir "${PROJECT_SOURCE_DIR}/alg/mqom/optimized/armv8")
        set(pqc_mqom_flags -march=armv8-a+crypto)
    else()
        message(FATAL_ERROR "Unknown PQC_BACKEND=${PQC_BACKEND_EFFECTIVE}")
    endif()

    set(pqc_mqom_sources "")
    foreach(file xof prg expand_mq keygen sign sign_memopt crypto_sign)
        list(APPEND pqc_mqom_sources "${pqc_mqom_dir}/${file}.c")
    endforeach()
    foreach(dir rijndael ggm_tree blc piop)
        file(GLOB pqc_mqom_part CONFIGURE_DEPENDS "${pqc_mqom_dir}/${dir}/*.c")
        list(APPEND pqc_mqom_sources ${pqc_mqom_part})
    endforeach()
    foreach(file KeccakHash KeccakSponge KeccakSpongetimes4 KeccakHashtimes4)
        list(APPEND pqc_mqom_sources "${pqc_mqom_dir}/sha3/${file}.c")
    endforeach()
    list(APPEND pqc_mqom_sources
        "${pqc_mqom_dir}/sha3/opt64/KeccakP-1600-opt64.c"
        "${pqc_mqom_dir}/sha3/opt64/KeccakP-1600-times4-on1.c"
        alg/mqom/adapter.c
        alg/mqom/randombytes.c)

    set(pqc_mqom_definitions
        MQOM2_PARAM_SECURITY=${PQC_MQOM_SECURITY}
        MQOM2_PARAM_BASE_FIELD=${PQC_MQOM_FIELD}
        MQOM2_PARAM_NBROUNDS=${PQC_MQOM_ROUNDS}
        MQOM2_PARAM_TRADEOFF=${PQC_MQOM_TRADEOFF}
        randombytes=pqc_mqom_randombytes
        APPLY_NAMESPACE=latclib_mqom_
        APPLY_PUBLIC_API_NAMESPACE=latclib_mqom_
        RIJNDAEL_CONSTANT_TIME_REF
        NO_MISALIGNED_ACCESSES)
    if(PQC_BACKEND_EFFECTIVE MATCHES "^(AVX2|GFNI)$")
        list(APPEND pqc_mqom_definitions FIELDS_AVX2)
    elseif(PQC_BACKEND_EFFECTIVE STREQUAL "NEON")
        list(APPEND pqc_mqom_definitions FIELDS_NEON)
    endif()

    pqc_add_variants(pqc_mqom
        SOURCES ${pqc_mqom_sources}
        INCLUDES
            "${pqc_mqom_dir}"
            "${pqc_mqom_dir}/sha3"
            "${pqc_mqom_dir}/sha3/opt64"
            "${pqc_mqom_dir}/rijndael"
            "${pqc_mqom_dir}/ggm_tree"
            "${pqc_mqom_dir}/blc"
            "${pqc_mqom_dir}/piop"
            "${pqc_mqom_dir}/fields"
            "${pqc_mqom_dir}/fields_bitsliced"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEFINITIONS ${pqc_mqom_definitions}
        COMPILE_OPTIONS ${pqc_mqom_flags}
        DEPENDS pqc)
endif()
