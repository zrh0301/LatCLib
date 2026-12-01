# Included from Test/CMakeLists.txt; paths remain relative to Test/.

# ---- Dilithium / Kyber ----

if(PQC_WITH_DILITHIUM)
    pqc_add_test(algorithm_dilithium_correctness
        SOURCES sig/test_sig.c sig/cases.c
        LIBS ${PQC_LINK_pqc}
        DEFINITIONS PQC_DILITHIUM_MODE=${PQC_DILITHIUM_MODE})
    pqc_add_test(algorithm_dilithium_performance
        SOURCES sig/test_sig.c sig/cases.c
        LIBS ${PQC_LINK_pqc}
        DEFINITIONS PQC_DILITHIUM_MODE=${PQC_DILITHIUM_MODE} PQC_PERF_ONLY)
    set_property(GLOBAL APPEND PROPERTY PQC_PERF_TEST_NAMES
        algorithm_dilithium_performance)
    pqc_record_benchmark(algorithm_dilithium_performance _)
endif()

if(PQC_WITH_KYBER)
    pqc_add_test(algorithm_kyber_correctness
        SOURCES enc/test_enc.c enc/cases.c
        LIBS ${PQC_LINK_pqc}
        DEFINITIONS PQC_KYBER_MODE=${PQC_KYBER_MODE})
    pqc_add_test(algorithm_kyber_performance
        SOURCES enc/test_enc.c enc/cases.c
        LIBS ${PQC_LINK_pqc}
        DEFINITIONS PQC_KYBER_MODE=${PQC_KYBER_MODE} PQC_PERF_ONLY)
    set_property(GLOBAL APPEND PROPERTY PQC_PERF_TEST_NAMES
        algorithm_kyber_performance)
    pqc_record_benchmark(algorithm_kyber_performance _)
endif()

# These tests exercise both lattice algorithms, so they need both modules.
if(PQC_WITH_DILITHIUM AND PQC_WITH_KYBER)
    pqc_add_test(operator_sampling_correctness
        SOURCES sampling/test_sampling.c LIBS ${PQC_LINK_pqc})

    pqc_add_test(operator_pack_correctness
        SOURCES pack/test_pack.c pack/cases.c
                pack/dilithium.c pack/kyber.c
        LIBS ${PQC_LINK_pqc})

    if(PQC_STLIB)
        pqc_add_test(operator_rng_correctness
            SOURCES rng/test_rng.c LIBS ${PQC_LINK_pqc})
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
            target_compile_definitions(operator_rng_correctness PRIVATE
                PQC_TEST_WRAP_GETRANDOM)
            target_link_options(operator_rng_correctness PRIVATE
                -Wl,--wrap=getrandom)
        endif()
    else()
        message(WARNING
            "operator_rng_correctness needs the static library for --wrap=getrandom; "
            "it is skipped because PQC_STLIB=OFF")
    endif()

    if(PQC_DILITHIUM_MODE EQUAL 0 AND PQC_KYBER_MODE EQUAL 0)
        pqc_add_test(algorithm_regression
            SOURCES regression/test_regression.c LIBS ${PQC_LINK_pqc})
    endif()
endif()

# ---- SNOVA R3 internal API test ----

if(PQC_WITH_SNOVA_R3)
    pqc_add_test(algorithm_snova_correctness
        SOURCES sig/internal/test_snova_r3.c
        LIBS ${PQC_LINK_pqc_snova_r3})

    pqc_add_test_executable(algorithm_snova_performance
        SOURCES perf/test_snova_perf.c LIBS ${PQC_LINK_pqc_snova_r3})
    foreach(snova_case keygen sign verify shake genkeys sk_expand
                       pk_expand sign_core verify_core)
        pqc_add_perf_case(algorithm_snova_${snova_case}_performance
            algorithm_snova_performance ${snova_case})
    endforeach()
endif()

# ---- Unified signature API ----

foreach(algorithm snova_r2 snova_r3 mayo mqom)
    string(TOUPPER "${algorithm}" algorithm_upper)
    if(PQC_WITH_${algorithm_upper})
        pqc_add_test(signature_${algorithm}_correctness
            SOURCES sig/test_signature_api.c
            LIBS ${PQC_LINK_pqc_${algorithm}}
            DEFINITIONS PQC_SIG_GETTER=pqc_${algorithm}_algorithm
            TIMEOUT 600 LABELS signatures)
    endif()
endforeach()

if(PQC_WITH_SNOVA_R2 AND PQC_WITH_SNOVA_R3 AND
   PQC_WITH_MAYO AND PQC_WITH_MQOM)
    pqc_add_test(signature_coexistence
        SOURCES sig/test_signature_link.c
        LIBS ${PQC_LINK_pqc_snova_r2} ${PQC_LINK_pqc_snova_r3}
             ${PQC_LINK_pqc_mayo} ${PQC_LINK_pqc_mqom}
        TIMEOUT 600 LABELS signatures)
endif()
