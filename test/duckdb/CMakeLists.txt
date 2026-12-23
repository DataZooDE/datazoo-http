# The scan layer against a DuckDB that is built already: a Catch2 program with DuckDB in it, and a loadable extension for a stock
# DuckDB of the same version. Separate from the library's own build, which knows no DuckDB. See run.sh.
cmake_minimum_required(VERSION 3.15)
project(datazoo_http_scan_test CXX)

set(DUCKDB_SOURCE "" CACHE PATH "DuckDB source tree")
set(DUCKDB_BUILD "" CACHE PATH "Where its static libraries are; searched recursively")
set(DUCKDB_COMPAT "" CACHE PATH "include directory of duckdb-compat")
set(DUCKDB_TAG "" CACHE STRING "Its version, e.g. v2.0.1; a stock DuckDB loads only extensions for exactly its own")
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(EXISTS "${DUCKDB_SOURCE}/src/include/duckdb/common/serializer/async_task_queue.hpp")
    set(DUCKDB_2 1)
else()
    set(DUCKDB_2 0)
endif()

set(ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
find_package(Threads REQUIRED)
find_package(Catch2 3 CONFIG REQUIRED)

file(GLOB_RECURSE DUCKDB_LIBS "${DUCKDB_BUILD}/libduckdb_*.a")
# only DuckDB itself and its third parties, not extensions
list(FILTER DUCKDB_LIBS EXCLUDE REGEX "/extension/|jemalloc")
file(GLOB THIRD_PARTY "${DUCKDB_SOURCE}/third_party/*/include")

add_library(scan STATIC
    ${ROOT}/src/http/request.cpp ${ROOT}/src/http/redactor.cpp ${ROOT}/src/http/governor.cpp ${ROOT}/src/http/pool.cpp
    ${ROOT}/src/http/exchange.cpp ${ROOT}/src/http/due_timer.cpp
    ${ROOT}/src/http_duckdb/query.cpp ${ROOT}/src/http_duckdb/fetcher.cpp ${ROOT}/src/http_duckdb/paged_scan.cpp
    scan_extension.cpp)
target_include_directories(scan PUBLIC ${ROOT}/src/include ${CMAKE_CURRENT_SOURCE_DIR} ${DUCKDB_COMPAT})
target_include_directories(scan SYSTEM PUBLIC ${DUCKDB_SOURCE}/src/include ${THIRD_PARTY})
target_compile_definitions(scan PUBLIC DATAZOO_HTTP_DUCKDB_2=${DUCKDB_2})
target_compile_options(scan PRIVATE -Wall -Wextra -Wno-deprecated-declarations) # DataChunk::SetValue, for 1.5

file(GLOB LOADER "${DUCKDB_SOURCE}/extension/loader/dummy_static_extension_loader.cpp") # 1.5 only

if(DUCKDB_BUILD)
    add_executable(scan_tests test_paged_scan.cpp ${LOADER})
    target_link_libraries(scan_tests PRIVATE scan Catch2::Catch2WithMain
        -Wl,--start-group ${DUCKDB_LIBS} -Wl,--end-group Threads::Threads ${CMAKE_DL_LIBS})
endif()

if(DUCKDB_BUILD AND DUCKDB_TAG)
    # the way DuckDB builds a loadable extension on Linux with DuckDB linked in
    add_library(scan_test MODULE entry.cpp ${LOADER})
    set_target_properties(scan_test PROPERTIES PREFIX "" SUFFIX ".duckdb_extension" CXX_VISIBILITY_PRESET hidden)
    target_link_libraries(scan_test PRIVATE scan -Wl,--start-group ${DUCKDB_LIBS} -Wl,--end-group Threads::Threads ${CMAKE_DL_LIBS}
        -Wl,--gc-sections -Wl,--exclude-libs,ALL)
    file(WRITE ${CMAKE_BINARY_DIR}/platform "linux_amd64")
    add_custom_command(TARGET scan_test POST_BUILD
        COMMAND ${CMAKE_COMMAND} -DABI_TYPE=CPP -DEXTENSION=$<TARGET_FILE:scan_test> -DPLATFORM_FILE=${CMAKE_BINARY_DIR}/platform
                -DVERSION_FIELD=${DUCKDB_TAG} -DEXTENSION_VERSION=test -DNULL_FILE=${DUCKDB_SOURCE}/scripts/null.txt
                -P ${DUCKDB_SOURCE}/scripts/append_metadata.cmake)
endif()
