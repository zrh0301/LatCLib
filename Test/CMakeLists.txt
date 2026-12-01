# Keep all registrations in this directory scope: relative source paths and
# CTest properties are shared by the included domain files.
include("${CMAKE_CURRENT_LIST_DIR}/operators.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/perf/tests.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/standard.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/ngcc/kem.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/ngcc/signatures.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/ngcc/kex.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/ngcc/common.cmake")

# Finalize only after every domain has registered its targets and benchmarks.
include("${CMAKE_CURRENT_LIST_DIR}/targets.cmake")
