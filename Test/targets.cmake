# Included from Test/CMakeLists.txt; paths remain relative to Test/.

pqc_finalize_performance_tests()

# ---- Aggregate targets ----

get_property(pqc_correctness_targets GLOBAL PROPERTY PQC_CORRECTNESS_TARGETS)

add_custom_target(run_test
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure -LE performance
    DEPENDS ${pqc_correctness_targets}
    WORKING_DIRECTORY "${PROJECT_BINARY_DIR}")

if(PQC_PERF_TESTS)
    # The benchmark list and the target dependencies both come from the
    # registrations above, so a newly added algorithm cannot be silently left
    # out of bench.sh or left unbuilt by the run_performance target.
    get_property(pqc_perf_cases GLOBAL PROPERTY PQC_PERF_CASES)
    get_property(pqc_perf_executables GLOBAL PROPERTY PQC_PERF_EXECUTABLES)
    list(REMOVE_DUPLICATES pqc_perf_executables)
    set(PQC_PERF_CASES "${pqc_perf_cases}")
    configure_file(${PROJECT_SOURCE_DIR}/Test/perf/run_performance.cmake
        "${PROJECT_BINARY_DIR}/run_performance.cmake" @ONLY)

    add_custom_target(run_performance
        COMMAND ${CMAKE_COMMAND} -DBUILD_DIR="${PQC_RUNTIME_OUTPUT_DIRECTORY}"
                -P "${PROJECT_BINARY_DIR}/run_performance.cmake"
        DEPENDS ${pqc_perf_executables}
        WORKING_DIRECTORY "${PROJECT_BINARY_DIR}")

    if(UNIX)
        configure_file(${PROJECT_SOURCE_DIR}/Test/perf/bench.sh.in
            "${PROJECT_BINARY_DIR}/bench.sh" @ONLY)
        execute_process(COMMAND chmod +x "${PROJECT_BINARY_DIR}/bench.sh"
            RESULT_VARIABLE bench_chmod_result)
        if(NOT bench_chmod_result EQUAL 0)
            message(FATAL_ERROR
                "Could not make ${PROJECT_BINARY_DIR}/bench.sh executable")
        endif()
    endif()
endif()
