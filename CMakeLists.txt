cmake_minimum_required(VERSION 3.15)

# datazoo-oauth2 -- provider-agnostic OAuth2 library for DuckDB extensions.
#
# Two consumption modes, both required (see README.md):
#
#  1. Standalone: `cmake -S . -B build && cmake --build build && ctest --test-dir build`
#     Builds ONLY the pure-logic sources (no duckdb.hpp, no network) into the
#     Catch2 unit-test binary. DuckDB is not available standalone, so the
#     full library target is not built in this mode.
#
#  2. add_subdirectory() from a DuckDB extension (e.g. duckdb-gdrive,
#     erpl-web), which has already put duckdb.hpp and DuckDB's vendored
#     httplib (`duckdb_httplib_openssl`) on the include path -- this is the
#     "two deliberate couplings" from hld.md §5.4, deliberate and permanent.
#     In this mode the full `datazoo_oauth2` static target is built and can
#     be linked with `target_link_libraries(<your_extension> PRIVATE datazoo_oauth2)`.
#
# We tell the two modes apart with get_directory_property(... PARENT_DIRECTORY):
# if this CMakeLists.txt has a parent, someone add_subdirectory()'d us and is
# expected to have wired up the DuckDB include paths already.

project(datazoo_oauth2 CXX)

set(CMAKE_CXX_STANDARD 17 CACHE STRING "C++ standard to enforce")
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_directory_property(DATAZOO_OAUTH2_HAS_PARENT PARENT_DIRECTORY)

find_package(OpenSSL REQUIRED)

# The DuckDB that is being built. In an extension it is the top-level project; a program that hosts DuckDB adds it as a subdirectory.
if(DuckDB_SOURCE_DIR)
    set(DATAZOO_DUCKDB_DIR "${DuckDB_SOURCE_DIR}")
else()
    set(DATAZOO_DUCKDB_DIR "${CMAKE_SOURCE_DIR}")
endif()

add_library(datazoo_oauth2_include INTERFACE)
target_include_directories(datazoo_oauth2_include INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/include>
)

# ---------------------------------------------------------------------------
# Source sets
# ---------------------------------------------------------------------------

# Pure-logic sources: no #include "duckdb.hpp", no network, no DuckDB linkage.
# These are the only sources compiled into the standalone Catch2 binary.
set(DATAZOO_OAUTH2_PURE_SOURCES
    src/oauth2_types.cpp
    src/oauth2_browser.cpp
    src/oauth2_callback_handler.cpp
    src/oauth2_url_pure.cpp
    src/http/request.cpp
    src/http/redactor.cpp
    src/http/governor.cpp
    src/http/pool.cpp
    src/http/exchange.cpp
    src/http/due_timer.cpp
    src/oauth2/callback.cpp
    src/oauth2/grants.cpp
    src/oauth2/json.cpp
    src/oauth2/loopback.cpp
    src/oauth2/provider.cpp
    src/oauth2/sockets.cpp
    src/oauth2/token_answer.cpp
    src/oauth2/token_login.cpp
    src/oauth2/token_store.cpp
)

# DuckDB-coupled sources: need duckdb.hpp and/or DuckDB's vendored httplib.
# Only built when we are add_subdirectory()'d into a DuckDB extension build.
set(DATAZOO_OAUTH2_DUCKDB_SOURCES
    src/charset_converter.cpp
    src/http_client.cpp
    src/timeout_http_client.cpp
    src/oauth2_server.cpp
    src/oauth2_flow_v2.cpp
    src/oauth2_secret_token_manager.cpp
)

# What a scan needs from DuckDB: cancellation, sandbox, HTTP log, PagedScan. Uses internal DuckDB API in fetcher.cpp only.
set(DATAZOO_HTTP_DUCKDB_SOURCES
    src/http_duckdb/query.cpp
    src/http_duckdb/fetcher.cpp
    src/http_duckdb/paged_scan.cpp
)

if(DATAZOO_OAUTH2_HAS_PARENT)
    # The client of before datazoo::http (erpl_web::HttpClient, OAuth2FlowV2, ...). A consumer that has moved leaves it out; a
    # second httplib and a second TLS client then no longer end up in its binary.
    option(DATAZOO_OAUTH2_OLD_CLIENT "Compile the old HTTP client into datazoo_oauth2" ON)
    if(NOT DATAZOO_OAUTH2_OLD_CLIENT)
        set(DATAZOO_OAUTH2_DUCKDB_SOURCES)
    endif()
    add_library(datazoo_oauth2 STATIC
        ${DATAZOO_OAUTH2_PURE_SOURCES}
        ${DATAZOO_OAUTH2_DUCKDB_SOURCES}
    )
    target_include_directories(datazoo_oauth2 PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/include>)
    target_compile_features(datazoo_oauth2 PUBLIC cxx_std_17)

    # DuckDB 1.5 / 2.0 from one source tree: the API-shape shims
    # (Identifier secret names, httplib renames) come from DataZooDE/duckdb-compat,
    # which the CONSUMER adds -- add_subdirectory(duckdb-compat) before this
    # directory -- exactly as it already provides duckdb.hpp and httplib.
    if(NOT TARGET duckdb_compat)
        message(FATAL_ERROR
            "datazoo-oauth2 needs the duckdb_compat target: add the "
            "DataZooDE/duckdb-compat submodule and add_subdirectory() it before datazoo-oauth2.")
    endif()
    # Include path only, NOT a link: DuckDB export()s and install(EXPORT)s
    # every extension target with its link dependencies, and any link to
    # duckdb_compat -- PUBLIC, PRIVATE or $<BUILD_INTERFACE:> -- fails the
    # generate step ("requires target duckdb_compat that is not in any export
    # set"). The shims are header-only and used only inside our .cpp files.
    get_target_property(DUCKDB_COMPAT_INCLUDE duckdb_compat INTERFACE_INCLUDE_DIRECTORIES)
    target_include_directories(datazoo_oauth2 PRIVATE ${DUCKDB_COMPAT_INCLUDE})
    target_link_libraries(datazoo_oauth2 PUBLIC OpenSSL::SSL OpenSSL::Crypto)

    # A target of its own: datazoo_oauth2 does not need scans. The DuckDB line is read from the source tree that is being built,
    # not with __has_include, which would also find the headers of a DuckDB installed on the machine.
    if(EXISTS "${DATAZOO_DUCKDB_DIR}/src/include/duckdb/common/serializer/async_task_queue.hpp")
        set(DATAZOO_HTTP_DUCKDB_2 1)
    else()
        set(DATAZOO_HTTP_DUCKDB_2 0)
    endif()
    add_library(datazoo_http_duckdb STATIC ${DATAZOO_HTTP_DUCKDB_SOURCES})
    target_compile_definitions(datazoo_http_duckdb PRIVATE DATAZOO_HTTP_DUCKDB_2=${DATAZOO_HTTP_DUCKDB_2})
    target_include_directories(datazoo_http_duckdb PRIVATE ${DUCKDB_COMPAT_INCLUDE})
    target_link_libraries(datazoo_http_duckdb PUBLIC datazoo_oauth2)

    # See the note on the unit-test target below: oauth2_browser.cpp needs
    # platform libraries on macOS and Windows. PUBLIC so a consumer linking
    # this static library inherits them -- otherwise the undefined symbols
    # surface in the CONSUMER's link step, which is a considerably worse place
    # to find out.
    if(APPLE)
        target_link_libraries(datazoo_oauth2 PUBLIC
            "-framework CoreFoundation"
            "-framework ApplicationServices"
        )
    elseif(WIN32)
        target_link_libraries(datazoo_oauth2 PUBLIC shell32 ws2_32)
    endif()

    # DuckDB installs and EXPORTS the consuming extension target. CMake refuses
    # to export a target that links one which is not itself in an export set:
    #
    #   install(EXPORT "DuckDBExports" ...) includes target "<ext>_extension"
    #   which requires target "datazoo_oauth2" that is not in any export set.
    #
    # Guarded on the variable being defined so a non-DuckDB parent (or the
    # standalone build) is unaffected. Same pattern as posthog-telemetry.
    if(DEFINED DUCKDB_EXPORT_SET)
        install(
            TARGETS datazoo_oauth2 datazoo_http_duckdb
            EXPORT "${DUCKDB_EXPORT_SET}"
            LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
            ARCHIVE DESTINATION "${INSTALL_LIB_DIR}"
        )
    endif()
else()
    message(STATUS
        "datazoo-oauth2: configuring standalone (no parent project). "
        "Only the pure-logic sources + Catch2 unit tests will be built; "
        "the full datazoo_oauth2 target requires DuckDB and is built when "
        "this repo is add_subdirectory()'d from a DuckDB extension.")
endif()

# ---------------------------------------------------------------------------
# datazoo_http_transport: Transport over httplib. A target of its own, so that nothing changes for a consumer of
# datazoo_oauth2 until it asks for it with -DDATAZOO_HTTP_TRANSPORT=ON. Needs OpenSSL and zlib.
#
# httplib is DuckDB's own where that is new enough (2.0.1: 0.53.1), and our copy of exactly that file otherwise (1.5.6: 0.27,
# which rewrites URLs). In both cases httplib_transport.cpp compiles it into a namespace of its own: it needs other httplib
# options than DuckDB's other users in the same binary, and two versions of one inline function would be undefined behaviour.
# ---------------------------------------------------------------------------
if(DATAZOO_OAUTH2_HAS_PARENT)
    option(DATAZOO_HTTP_TRANSPORT "Build datazoo_http_transport" OFF)
else()
    option(DATAZOO_HTTP_TRANSPORT "Build datazoo_http_transport" ON)
endif()
if(DATAZOO_HTTP_TRANSPORT)
    find_package(ZLIB REQUIRED)
    find_package(Threads REQUIRED)

    set(DATAZOO_HTTPLIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/httplib")
    set(DATAZOO_DUCKDB_HTTPLIB "${DATAZOO_DUCKDB_DIR}/third_party/httplib/httplib.hpp")
    if(DATAZOO_OAUTH2_HAS_PARENT AND EXISTS "${DATAZOO_DUCKDB_HTTPLIB}")
        file(STRINGS "${DATAZOO_DUCKDB_HTTPLIB}" DATAZOO_HTTPLIB_VERSION REGEX "define CPPHTTPLIB_VERSION \"" LIMIT_COUNT 1)
        string(REGEX REPLACE ".*\"([0-9.]+)\".*" "\\1" DATAZOO_HTTPLIB_VERSION "${DATAZOO_HTTPLIB_VERSION}")
        if(NOT DATAZOO_HTTPLIB_VERSION VERSION_LESS 0.53.1)
            set(DATAZOO_HTTPLIB_DIR "${DATAZOO_DUCKDB_DIR}/third_party/httplib")
        endif()
    endif()
    message(STATUS "datazoo_http_transport: httplib from ${DATAZOO_HTTPLIB_DIR}")

    add_library(datazoo_http_transport STATIC
        src/http/resolver.cpp
        src/http/httplib_transport.cpp
    )
    target_include_directories(datazoo_http_transport PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/include>)
    # BEFORE: a consumer has DuckDB's older httplib on its include path
    target_include_directories(datazoo_http_transport BEFORE PRIVATE $<BUILD_INTERFACE:${DATAZOO_HTTPLIB_DIR}>)
    target_compile_features(datazoo_http_transport PUBLIC cxx_std_17)
    target_link_libraries(datazoo_http_transport PUBLIC OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB Threads::Threads)
    if(APPLE)
        target_link_libraries(datazoo_http_transport PUBLIC
            "-framework CoreFoundation" "-framework CFNetwork" "-framework Security")
    elseif(WIN32)
        target_link_libraries(datazoo_http_transport PUBLIC ws2_32 crypt32)
    endif()
    if(MSVC)
        target_compile_options(datazoo_http_transport PRIVATE /bigobj) # httplib is one large header
    endif()
    if(DATAZOO_OAUTH2_HAS_PARENT)
        if(DEFINED DUCKDB_EXPORT_SET) # see datazoo_oauth2 above
            install(TARGETS datazoo_http_transport EXPORT "${DUCKDB_EXPORT_SET}"
                LIBRARY DESTINATION "${INSTALL_LIB_DIR}" ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
        endif()
    else()
        # what httplib.hpp needs of DuckDB, which is not here
        target_include_directories(datazoo_http_transport PRIVATE test/duckdb_shim)
    endif()
endif()

# ---------------------------------------------------------------------------
# Catch2 unit tests -- pure-logic only, no DuckDB linkage, no network.
# ---------------------------------------------------------------------------
# Only when we are the top-level project. A consumer that add_subdirectory()s
# this library wants the library, not its test suite.
#
# Building them in a consumer's tree is not merely wasteful, it breaks the
# build: vcpkg ships Catch2 against the DYNAMIC CRT (/MD) while a DuckDB
# extension compiles its sources against the STATIC one (/MT), so the link
# fails with
#
#   Catch2.lib(catch_stringref.cpp.obj) : error LNK2038: mismatch detected for
#   'RuntimeLibrary': value 'MD_DynamicRelease' doesn't match value
#   'MT_StaticRelease' in oauth2_types.cpp.obj
#
# That is what broke duckdb-gdrive's Windows LTS build. It surfaced there and
# not in erpl-web purely because gdrive's vcpkg manifest happens to include
# catch2, so find_package succeeded and the target got built; erpl-web's does
# not, so it was silently skipped. Consumers should not depend on that luck.
if(NOT DATAZOO_OAUTH2_HAS_PARENT)
find_package(Catch2 3 CONFIG QUIET)
if(Catch2_FOUND)
    # NOTE for anyone adding a test here: this target is built on Windows and macOS in CI,
    # not only on Linux, and the sources are globbed - so a new file is compiled everywhere
    # whether or not its test cases run anywhere. POSIX-only APIs therefore break the build
    # for everyone: setenv/unsetenv, getpid, <unistd.h>, fork. MSVC has none of them.
    #
    # Guard the WHOLE body of a platform-specific file, helpers included. A helper sitting
    # outside the guard still has to compile even when every test using it is excluded, which
    # is exactly how the Windows leg broke once already.
    file(GLOB DATAZOO_OAUTH2_TEST_SOURCES CONFIGURE_DEPENDS test/test_*.cpp)
    if(DATAZOO_OAUTH2_TEST_SOURCES)
        add_executable(datazoo_oauth2_unit_tests
            ${DATAZOO_OAUTH2_PURE_SOURCES}
            ${DATAZOO_OAUTH2_TEST_SOURCES}
        )
        target_include_directories(datazoo_oauth2_unit_tests PRIVATE src/include)
        target_compile_features(datazoo_oauth2_unit_tests PRIVATE cxx_std_17)
        target_link_libraries(datazoo_oauth2_unit_tests PRIVATE
            Catch2::Catch2WithMain
            OpenSSL::Crypto
        )

        # oauth2_browser.cpp opens the system browser through platform APIs.
        # On Linux that is fork/exec and needs nothing; on macOS and Windows it
        # needs libraries the linker will not find by itself. This never
        # surfaced before CI existed, because the library had only ever been
        # built on Linux -- which is the entire argument for having CI here
        # rather than discovering it in a consumer's release build.
        if(APPLE)
            target_link_libraries(datazoo_oauth2_unit_tests PRIVATE
                "-framework CoreFoundation"
                "-framework ApplicationServices"
            )
        elseif(WIN32)
            # ShellExecute* lives in shell32, the sockets of the loopback listener in ws2_32.
            target_link_libraries(datazoo_oauth2_unit_tests PRIVATE shell32 ws2_32)
        endif()

        set_target_properties(datazoo_oauth2_unit_tests PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test"
        )

        # Match the static CRT (/MT) of vcpkg-provided deps (Catch2/OpenSSL
        # ship from a *-static-* triplet on Windows). Without this, a naked
        # add_executable() defaults to /MD and fails to link Catch2 with
        # LNK2038 (RuntimeLibrary mismatch). Same gotcha quack-oauth hit
        # (quack-oauth/CMakeLists.txt) -- MSVC-only, ignored elsewhere.
        if(MSVC)
            set_target_properties(datazoo_oauth2_unit_tests PROPERTIES
                MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
            )
        endif()

        include(CTest)
        include(Catch)
        catch_discover_tests(datazoo_oauth2_unit_tests)
    endif()

    # Real sockets on loopback, no internet. The notes above on Windows and macOS hold here too.
    if(DATAZOO_HTTP_TRANSPORT)
        file(GLOB DATAZOO_HTTP_TRANSPORT_TESTS CONFIGURE_DEPENDS test/transport/test_*.cpp)
        add_executable(datazoo_http_transport_tests
            ${DATAZOO_HTTP_TRANSPORT_TESTS}
            src/http/request.cpp
            src/http/governor.cpp
            src/http/pool.cpp
            src/http/exchange.cpp
        )
        target_link_libraries(datazoo_http_transport_tests PRIVATE datazoo_http_transport Catch2::Catch2WithMain)
        set_target_properties(datazoo_http_transport_tests PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
        if(MSVC)
            set_target_properties(datazoo_http_transport datazoo_http_transport_tests PROPERTIES
                MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        endif()
        catch_discover_tests(datazoo_http_transport_tests PROPERTIES TIMEOUT 120)

        add_executable(datazoo_http_process_exit test/transport/process_exit.cpp)
        target_link_libraries(datazoo_http_process_exit PRIVATE datazoo_http_transport)
        if(MSVC)
            set_target_properties(datazoo_http_process_exit PROPERTIES
                MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        endif()
        add_test(NAME openssl_stays_usable_until_exit COMMAND datazoo_http_process_exit)
    endif()
else()
    message(STATUS "datazoo-oauth2: Catch2 3 not found, unit test target skipped.")
endif()
endif() # NOT DATAZOO_OAUTH2_HAS_PARENT

# ---------------------------------------------------------------------------
# S-0.15 / REQ-A-03: zero-vendor-names CI gate, wired into the build so it
# runs the same way locally and in CI (`cmake --build build --target
# check_no_vendor_names`, or via `ctest` alongside the unit tests).
# ---------------------------------------------------------------------------
find_program(DATAZOO_OAUTH2_BASH_EXE bash)
if(DATAZOO_OAUTH2_BASH_EXE)
    add_custom_target(check_no_vendor_names
        COMMAND ${DATAZOO_OAUTH2_BASH_EXE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_no_vendor_names.sh
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        COMMENT "Checking src/ for vendor-specific code (REQ-A-03)"
        VERBATIM
    )
    include(CTest)
    add_test(NAME check_no_vendor_names
        COMMAND ${DATAZOO_OAUTH2_BASH_EXE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_no_vendor_names.sh
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    )
endif()
