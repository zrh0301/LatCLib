# Included from Test/CMakeLists.txt; paths remain relative to Test/.

if(PQC_WITH_NGCC_DOVE)
    pqc_add_test(ngcc_dove_rng_failure_regression
        SOURCES ngcc/test_dove_rng_failure.c LIBS ${PQC_LINK_pqc}
        DEFINITIONS DOVE_PARAM_SET=DOVE128 LABELS ngcc)
    pqc_add_test(ngcc_dove_kat
        SOURCES ngcc/test_dove_kat.c
        LIBS ${PQC_LINK_pqc_ngcc_dove}
        DEFINITIONS
            PQC_DOVE_KAT_FILE="${PROJECT_SOURCE_DIR}/Test/ngcc/vectors/KAT_SIG_dove_pkc_skc_128.txt"
        TIMEOUT 900 LABELS ngcc)
    if(NOT PQC_NGCC_DOVE_PARAM STREQUAL "128" OR PQC_NGCC_DOVE_BIND_SALT)
        set_tests_properties(ngcc_dove_kat PROPERTIES DISABLED TRUE)
    endif()

    # The submitted construction appends a salt that its verifier never reads
    # (sign-09-1), so that trailer is excluded from the tampering checks.
    # PQC_NGCC_DOVE_BIND_SALT binds it into the target and covers it.
    if(PQC_NGCC_DOVE_BIND_SALT)
        set(pqc_dove_trailer 0)
    elseif(PQC_NGCC_DOVE_PARAM STREQUAL "128")
        set(pqc_dove_trailer 24)
    elseif(PQC_NGCC_DOVE_PARAM STREQUAL "256")
        set(pqc_dove_trailer 40)
    else()
        set(pqc_dove_trailer 72)
    endif()
    pqc_add_test(signature_ngcc_dove_correctness
        SOURCES sig/test_signature_api.c
        LIBS ${PQC_LINK_pqc_ngcc_dove}
        DEFINITIONS
            PQC_SIG_GETTER=pqc_ngcc_dove_algorithm
            PQC_SIG_TAMPER_TRAILER=${pqc_dove_trailer}
        TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_VDOO)
    pqc_add_ngcc_test(ngcc_vdoo_hardening
        SOURCES ngcc/test_vdoo_hardening.c
        LIBS ${PQC_LINK_pqc_ngcc_vdoo}
        DEFINITIONS ${pqc_vdoo_namespace}
            crypto_sign=pqc_vdoo_crypto_sign
            crypto_sign_keypair=pqc_vdoo_crypto_sign_keypair
            crypto_sign_open=pqc_vdoo_crypto_sign_open)
    pqc_add_test(ngcc_vdoo_kat
        SOURCES ngcc/test_vdoo_kat.c
        LIBS ${PQC_LINK_pqc_ngcc_vdoo}
        DEFINITIONS
            ${pqc_vdoo_namespace}
            PQC_VDOO_KAT_FILE="${PROJECT_SOURCE_DIR}/Test/ngcc/vectors/KAT_SIG_VDOO-128.txt"
        TIMEOUT 900 LABELS ngcc)
    if(NOT PQC_NGCC_VDOO_PARAM STREQUAL "128")
        set_tests_properties(ngcc_vdoo_kat PROPERTIES DISABLED TRUE)
    endif()

    # VDOO hashes the salt into the target, so the whole signature field is
    # authenticated and any byte flip must be rejected.
    pqc_add_test(signature_ngcc_vdoo_correctness
        SOURCES sig/test_signature_api.c
        LIBS ${PQC_LINK_pqc_ngcc_vdoo}
        DEFINITIONS
            PQC_SIG_GETTER=pqc_ngcc_vdoo_algorithm
            PQC_SIG_TAMPER_TRAILER=0
        TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_FLEXTREE)
    pqc_add_test(ngcc_flextree_hash_failure_regression
        SOURCES ngcc/test_flextree_hash_failures.c LIBS ${PQC_LINK_pqc}
        LABELS ngcc)
    pqc_add_test(ngcc_flextree_kat
        SOURCES ngcc/test_flextree_kat.c
        LIBS ${PQC_LINK_pqc_ngcc_flextree}
        DEFINITIONS
            sig_keygen=pqc_ngcc_flextree_keygen
            sig_sign=pqc_ngcc_flextree_sign
            sig_verify=pqc_ngcc_flextree_verify
            sig_get_pk_len_bytes=pqc_ngcc_flextree_pk_len
            sig_get_sk_len_bytes=pqc_ngcc_flextree_sk_len
            sig_get_sn_len_bytes=pqc_ngcc_flextree_sig_len
            PQC_FLEXTREE_KAT_FILE="${PROJECT_SOURCE_DIR}/Test/ngcc/vectors/KAT_SIG_Flextree-160f.txt"
        TIMEOUT 900 LABELS ngcc)
    # The strict build changes the OTS signer predicate (sign-11-7), so its
    # signatures intentionally differ from the published vectors.
    if(PQC_NGCC_FLEXTREE_STRICT)
        set_tests_properties(ngcc_flextree_kat PROPERTIES DISABLED TRUE)
    endif()

    # FlexTree binds every signature field into the root, including the PORS
    # padding that the reference signer zeroes, so any byte flip is rejected.
    pqc_add_test(signature_ngcc_flextree_correctness
        SOURCES sig/test_signature_api.c
        LIBS ${PQC_LINK_pqc_ngcc_flextree}
        DEFINITIONS
            PQC_SIG_GETTER=pqc_ngcc_flextree_algorithm
            PQC_SIG_TAMPER_TRAILER=0
        TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_OCTARINE)
    pqc_add_ngcc_test(ngcc_octarine_kat
        SOURCES ngcc/test_octarine_kat.c
        LIBS ${PQC_LINK_pqc_ngcc_octarine})
    target_include_directories(ngcc_octarine_kat PRIVATE
        "${pqc_octarine_ref}" "${pqc_octarine_ref}/arith")
    if(PQC_STLIB)
        pqc_add_ngcc_test(ngcc_octarine_hardening
            SOURCES ngcc/test_octarine_hardening.c
            LIBS ${PQC_LINK_pqc_ngcc_octarine})
        target_include_directories(ngcc_octarine_hardening PRIVATE
            "${pqc_octarine_ref}" "${pqc_octarine_ref}/arith")
        target_link_options(ngcc_octarine_hardening PRIVATE
            -Wl,--wrap=pseudoXOF -Wl,--wrap=get_random_number)
    endif()
    pqc_add_test(signature_ngcc_octarine_correctness
        SOURCES sig/test_signature_api.c
        LIBS ${PQC_LINK_pqc_ngcc_octarine}
        DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_octarine_algorithm
        TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_PHOENIX)
    pqc_add_ngcc_test(ngcc_phoenix_kat
        SOURCES ngcc/test_phoenix_kat.c LIBS ${PQC_LINK_pqc_ngcc_phoenix})
    target_include_directories(ngcc_phoenix_kat PRIVATE
        "${PROJECT_SOURCE_DIR}/alg/ngcc_phoenix")
    pqc_add_test(signature_ngcc_phoenix_correctness
        SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_phoenix}
        DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_phoenix_algorithm PQC_SIG_VARIABLE_BYTES=1
        TIMEOUT 600 LABELS signatures)
    if(PQC_STLIB)
        pqc_add_ngcc_test(ngcc_phoenix_hardening
            SOURCES ngcc/test_phoenix_hardening.c LIBS ${PQC_LINK_pqc_ngcc_phoenix})
        target_include_directories(ngcc_phoenix_hardening PRIVATE
            "${PROJECT_SOURCE_DIR}/alg/ngcc_phoenix")
        target_link_options(ngcc_phoenix_hardening PRIVATE
            -Wl,--wrap=shake256 -Wl,--wrap=pqc_ngcc_phoenix_h2_generate_indices
            -Wl,--wrap=pqc_ngcc_phoenix_chain_lengths
            -Wl,--wrap=pqc_ngcc_phoenix_thash_fin -Wl,--wrap=pqc_randombytes)
    endif()
endif()

if(PQC_WITH_NGCC_AIGIS_SIG)
    pqc_add_test(ngcc_aigis_sig_kat
        SOURCES ngcc/test_aigis_sig_kat.c
        LIBS ${PQC_LINK_pqc_ngcc_aigis_sig}
        DEFINITIONS
            PARAMS=1
            PQC_AIGIS_SIG_KAT_FILE="${PROJECT_SOURCE_DIR}/Test/ngcc/vectors/KAT_SIG_Aigis-sig1.txt"
        TIMEOUT 900 LABELS ngcc)
    target_compile_options(ngcc_aigis_sig_kat PRIVATE
        -include "${PROJECT_SOURCE_DIR}/alg/ngcc_aigis_sig/namespace.h")
    # The strict build fixes the challenge sign schedule (sign-01-5), so its
    # signatures intentionally differ from the published vectors.
    if(PQC_NGCC_AIGIS_SIG_STRICT)
        set_tests_properties(ngcc_aigis_sig_kat PROPERTIES DISABLED TRUE)
    endif()

    # The adapter zero-pads the variable-length signature and authenticates the
    # whole fixed field, so any byte flip must be rejected.
    pqc_add_test(signature_ngcc_aigis_sig_correctness
        SOURCES sig/test_signature_api.c
        LIBS ${PQC_LINK_pqc_ngcc_aigis_sig}
        DEFINITIONS
            PQC_SIG_GETTER=pqc_ngcc_aigis_sig_algorithm
            PQC_SIG_TAMPER_TRAILER=0
        TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_TSUOV)
    if(PQC_STLIB)
        find_package(Threads REQUIRED)
        pqc_add_test(ngcc_tsuov_hardening
            SOURCES ngcc/test_tsuov_hardening.c
            LIBS ${PQC_LINK_pqc_ngcc_tsuov} Threads::Threads
            DEFINITIONS TSUOV_VARIANT=${PQC_NGCC_TSUOV_PARAM}
            TIMEOUT 120 LABELS ngcc)
        target_include_directories(ngcc_tsuov_hardening PRIVATE
            "${PROJECT_SOURCE_DIR}/alg/ngcc_tsuov/reference")
        target_compile_options(ngcc_tsuov_hardening PRIVATE
            -include "${PROJECT_SOURCE_DIR}/alg/ngcc_tsuov/namespace.h")
        target_link_options(ngcc_tsuov_hardening PRIVATE
            -Wl,--wrap=pqc_randombytes -Wl,--wrap=pqc_ngcc_tsuov_core_verify)
    endif()
    pqc_add_test(ngcc_tsuov_kat
        SOURCES ngcc/test_tsuov_kat.c
        LIBS ${PQC_LINK_pqc_ngcc_tsuov}
        DEFINITIONS
            PQC_TSUOV_KAT_FILE="${PROJECT_SOURCE_DIR}/Test/ngcc/vectors/KAT_SIG_TSUOV-128.txt"
        TIMEOUT 900 LABELS ngcc)
    target_compile_options(ngcc_tsuov_kat PRIVATE
        -include "${PROJECT_SOURCE_DIR}/alg/ngcc_tsuov/namespace.h")
    # Only the 128-bit instance has a stored source-generated regression vector.
    if(NOT PQC_NGCC_TSUOV_PARAM STREQUAL "128")
        set_tests_properties(ngcc_tsuov_kat PROPERTIES DISABLED TRUE)
    endif()

    # The construction hashes the salt into the target, so the whole signature
    # field is authenticated and any byte flip must be rejected.
    pqc_add_test(signature_ngcc_tsuov_correctness
        SOURCES sig/test_signature_api.c
        LIBS ${PQC_LINK_pqc_ngcc_tsuov}
        DEFINITIONS
            PQC_SIG_GETTER=pqc_ngcc_tsuov_algorithm
            PQC_SIG_TAMPER_TRAILER=0
        TIMEOUT 600 LABELS signatures)
endif()

foreach(algorithm dove vdoo flextree octarine phoenix aigis_sig tsuov qingluan compass_sig cedrus_c cedrus_alpha chinith galas greatwall)
    string(TOUPPER "${algorithm}" algorithm_upper)
    if(PQC_WITH_NGCC_${algorithm_upper})
        set(target signature_ngcc_${algorithm}_performance)
        pqc_add_test_executable(${target}
            SOURCES perf/test_signature_perf.c
            LIBS ${PQC_LINK_pqc_ngcc_${algorithm}}
            DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_${algorithm}_algorithm)
        foreach(case keygen sign open)
            pqc_add_perf_case(signature_ngcc_${algorithm}_${case}_performance
                ${target} ${case})
        endforeach()
    endif()
endforeach()

if(PQC_WITH_NGCC_QINGLUAN)
    pqc_add_ngcc_test(ngcc_qingluan_kat SOURCES ngcc/test_qingluan_kat.c LIBS ${PQC_LINK_pqc_ngcc_qingluan})
    target_include_directories(ngcc_qingluan_kat PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_qingluan")
    if(PQC_STLIB)
        pqc_add_ngcc_test(ngcc_qingluan_hardening SOURCES ngcc/test_qingluan_hardening.c LIBS ${PQC_LINK_pqc_ngcc_qingluan})
        target_include_directories(ngcc_qingluan_hardening PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_qingluan")
        target_link_options(ngcc_qingluan_hardening PRIVATE -Wl,--wrap=malloc -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
    endif()
    pqc_add_test(signature_ngcc_qingluan_correctness SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_qingluan} DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_qingluan_algorithm TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_COMPASS_SIG)
    pqc_add_ngcc_test(ngcc_compass_sig_kat SOURCES ngcc/test_compass_sig_kat.c LIBS ${PQC_LINK_pqc_ngcc_compass_sig})
    pqc_add_test(signature_ngcc_compass_sig_correctness SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_compass_sig} DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_compass_sig_algorithm TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_COMPASS_SIG)
    target_include_directories(ngcc_compass_sig_kat PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_compass_sig")
    pqc_add_ngcc_test(ngcc_compass_sig_stream SOURCES ngcc/test_compass_sig_stream.c LIBS ${PQC_LINK_pqc_ngcc_compass_sig})
    target_include_directories(ngcc_compass_sig_stream PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_compass_sig")
    target_compile_options(ngcc_compass_sig_stream PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_compass_sig/namespace.h")
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_compass_sig_hardening SOURCES ngcc/test_compass_sig_hardening.c LIBS ${PQC_LINK_pqc_ngcc_compass_sig})
        target_include_directories(ngcc_compass_sig_hardening PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_compass_sig")
        target_link_options(ngcc_compass_sig_hardening PRIVATE -Wl,--wrap=malloc -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
    endif()
endif()

if(PQC_WITH_NGCC_CEDRUS_C)
    pqc_add_ngcc_test(ngcc_cedrus_c_kat SOURCES ngcc/test_cedrus_c_kat.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_c})
    pqc_add_test(signature_ngcc_cedrus_c_correctness SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_c} DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_cedrus_c_algorithm TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_CEDRUS_C)
    target_include_directories(ngcc_cedrus_c_kat PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_c")
    pqc_add_ngcc_test(ngcc_cedrus_c_encoding SOURCES ngcc/test_cedrus_c_encoding.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_c})
    target_include_directories(ngcc_cedrus_c_encoding PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_c")
    target_compile_options(ngcc_cedrus_c_encoding PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_c/namespace.h")
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_cedrus_c_hardening SOURCES ngcc/test_cedrus_c_hardening.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_c})
        target_include_directories(ngcc_cedrus_c_hardening PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_c")
        target_link_options(ngcc_cedrus_c_hardening PRIVATE -Wl,--wrap=malloc -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
    endif()
endif()

if(PQC_WITH_NGCC_CEDRUS_ALPHA)
    pqc_add_ngcc_test(ngcc_cedrus_alpha_kat SOURCES ngcc/test_cedrus_alpha_kat.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_alpha})
    pqc_add_test(signature_ngcc_cedrus_alpha_correctness SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_alpha} DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_cedrus_alpha_algorithm TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_CEDRUS_ALPHA)
    target_include_directories(ngcc_cedrus_alpha_kat PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_alpha")
    pqc_add_ngcc_test(ngcc_cedrus_alpha_encoding SOURCES ngcc/test_cedrus_alpha_encoding.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_alpha})
    target_include_directories(ngcc_cedrus_alpha_encoding PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_alpha")
    target_compile_options(ngcc_cedrus_alpha_encoding PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_alpha/namespace.h")
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_cedrus_alpha_hardening SOURCES ngcc/test_cedrus_alpha_hardening.c LIBS ${PQC_LINK_pqc_ngcc_cedrus_alpha})
        target_include_directories(ngcc_cedrus_alpha_hardening PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_cedrus_alpha")
        target_link_options(ngcc_cedrus_alpha_hardening PRIVATE -Wl,--wrap=malloc -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
    endif()
endif()

if(PQC_WITH_NGCC_CHINITH)
    pqc_add_ngcc_test(ngcc_chinith_kat SOURCES ngcc/test_chinith_kat.c LIBS ${PQC_LINK_pqc_ngcc_chinith})
    pqc_add_test(signature_ngcc_chinith_correctness SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_chinith} DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_chinith_algorithm TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_CHINITH)
    target_include_directories(ngcc_chinith_kat PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith")
    pqc_add_ngcc_test(ngcc_chinith_stream SOURCES ngcc/test_chinith_stream.c LIBS ${PQC_LINK_pqc_ngcc_chinith})
    target_include_directories(ngcc_chinith_stream PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith" "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith/reference")
    target_compile_options(ngcc_chinith_stream PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith/namespace.h")
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_chinith_hardening SOURCES ngcc/test_chinith_hardening.c LIBS ${PQC_LINK_pqc_ngcc_chinith})
        target_include_directories(ngcc_chinith_hardening PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_chinith")
        target_link_options(ngcc_chinith_hardening PRIVATE -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
    endif()
endif()

if(PQC_WITH_NGCC_GALAS)
    pqc_add_ngcc_test(ngcc_galas_kat SOURCES ngcc/test_galas_kat.c LIBS ${PQC_LINK_pqc_ngcc_galas})
    pqc_add_test(signature_ngcc_galas_correctness SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_galas} DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_galas_algorithm TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_GALAS)
    target_include_directories(ngcc_galas_kat PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_galas")
    pqc_add_ngcc_test(ngcc_galas_stream SOURCES ngcc/test_galas_stream.c LIBS ${PQC_LINK_pqc_ngcc_galas})
    target_include_directories(ngcc_galas_stream PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_galas" "${PROJECT_SOURCE_DIR}/alg/ngcc_galas/reference")
    target_compile_definitions(ngcc_galas_stream PRIVATE GALAS_INSTANCE=GALAS_160F)
    target_compile_options(ngcc_galas_stream PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_galas/namespace.h")
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_galas_hardening SOURCES ngcc/test_galas_hardening.c LIBS ${PQC_LINK_pqc_ngcc_galas})
        target_include_directories(ngcc_galas_hardening PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_galas")
        target_link_options(ngcc_galas_hardening PRIVATE -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
    endif()
endif()

if(PQC_WITH_NGCC_GREATWALL)
    pqc_add_ngcc_test(ngcc_greatwall_kat SOURCES ngcc/test_greatwall_kat.c LIBS ${PQC_LINK_pqc_ngcc_greatwall})
    pqc_add_test(signature_ngcc_greatwall_correctness SOURCES sig/test_signature_api.c LIBS ${PQC_LINK_pqc_ngcc_greatwall} DEFINITIONS PQC_SIG_GETTER=pqc_ngcc_greatwall_algorithm TIMEOUT 600 LABELS signatures)
endif()

if(PQC_WITH_NGCC_GREATWALL)
    target_include_directories(ngcc_greatwall_kat PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall")
    pqc_add_ngcc_test(ngcc_greatwall_stream SOURCES ngcc/test_greatwall_stream.c LIBS ${PQC_LINK_pqc_ngcc_greatwall})
    target_include_directories(ngcc_greatwall_stream PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall" "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall/reference")
    target_compile_options(ngcc_greatwall_stream PRIVATE -include "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall/namespace.h")
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_greatwall_hardening SOURCES ngcc/test_greatwall_hardening.c LIBS ${PQC_LINK_pqc_ngcc_greatwall})
        target_include_directories(ngcc_greatwall_hardening PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_greatwall")
        target_link_options(ngcc_greatwall_hardening PRIVATE -Wl,--wrap=malloc -Wl,--wrap=sha3_init -Wl,--wrap=sha3_update)
    endif()
endif()
