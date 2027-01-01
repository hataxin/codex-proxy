cmake_minimum_required(VERSION 3.15)

if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()

project(codex-proxy VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(STATIC_RUNTIME "Use static MSVC CRT (/MT) for self-contained binaries" ON)
option(BUILD_TESTS "Build CTest unit and hook verification suites" OFF)
option(BUILD_BENCHMARKS "Build the local routing and loopback benchmarks" OFF)
option(VERIFY_MODELS "Run the optional Python/Z3 invariant checks with CTest" OFF)

if(MSVC)
    add_compile_options(/utf-8)
    if(STATIC_RUNTIME)
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    else()
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
    endif()
    add_compile_definitions(NOMINMAX)
endif()

set(THIRD_PARTY_MINHOOK_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/minhook")
set(THIRD_PARTY_JSON_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nlohmann/include")

set(MINHOOK_SOURCES
    "${THIRD_PARTY_MINHOOK_DIR}/src/buffer.c"
    "${THIRD_PARTY_MINHOOK_DIR}/src/hook.c"
    "${THIRD_PARTY_MINHOOK_DIR}/src/trampoline.c"
)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    list(APPEND MINHOOK_SOURCES "${THIRD_PARTY_MINHOOK_DIR}/src/hde/hde64.c")
else()
    list(APPEND MINHOOK_SOURCES "${THIRD_PARTY_MINHOOK_DIR}/src/hde/hde32.c")
endif()

set(CODEX_PROXY_CORE_SOURCES
    "src/dll_entry.cpp"
    "src/intercept/InterceptState.cpp"
    "src/intercept/TcpIntercept.cpp"
    "src/intercept/DnsIntercept.cpp"
    "src/intercept/UdpIntercept.cpp"
    "src/intercept/ProcessIntercept.cpp"
    "src/intercept/HookOrchestrator.cpp"
    "src/shim/VersionForwarder.cpp"
)

add_library(codex_proxy SHARED ${MINHOOK_SOURCES} ${CODEX_PROXY_CORE_SOURCES})
if(MSVC)
    set_target_properties(codex_proxy PROPERTIES
        LINK_FLAGS "/DEF:\"${CMAKE_CURRENT_SOURCE_DIR}/src/shim/version.def\""
    )
else()
    target_link_options(codex_proxy PRIVATE "-Wl,${CMAKE_CURRENT_SOURCE_DIR}/src/shim/version.def")
endif()

target_include_directories(codex_proxy PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${THIRD_PARTY_MINHOOK_DIR}/include"
    "${THIRD_PARTY_MINHOOK_DIR}/src/hde"
    "${THIRD_PARTY_JSON_INCLUDE}"
)
target_link_libraries(codex_proxy PRIVATE ws2_32)

add_library(userenv SHARED "src/shim/UserEnvShim.cpp")
if(MSVC)
    set_target_properties(userenv PROPERTIES
        LINK_FLAGS "/DEF:\"${CMAKE_CURRENT_SOURCE_DIR}/src/shim/userenv.def\""
    )
else()
    target_link_options(userenv PRIVATE "-Wl,${CMAKE_CURRENT_SOURCE_DIR}/src/shim/userenv.def")
endif()
target_include_directories(userenv PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
add_dependencies(userenv codex_proxy)

if(WIN32)
    set_target_properties(codex_proxy PROPERTIES PREFIX "" OUTPUT_NAME "codex_proxy")
    set_target_properties(userenv PROPERTIES PREFIX "" OUTPUT_NAME "userenv")

    add_executable(CodexLauncher WIN32 "src/launcher/CodexLauncher.cpp")
    target_include_directories(CodexLauncher PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${THIRD_PARTY_JSON_INCLUDE}")
    target_compile_definitions(CodexLauncher PRIVATE UNICODE _UNICODE)
    target_link_libraries(CodexLauncher PRIVATE shell32 comdlg32 user32)
    add_dependencies(CodexLauncher codex_proxy)

    add_executable(CodexNativeHook WIN32 "src/launcher/CodexNativeHook.cpp")
    target_include_directories(CodexNativeHook PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_definitions(CodexNativeHook PRIVATE UNICODE _UNICODE)
    target_link_libraries(CodexNativeHook PRIVATE ole32 shell32 user32)
    add_dependencies(CodexNativeHook codex_proxy)

    add_executable(codex-proxy "src/launcher/CodexProxyCli.cpp")
    target_include_directories(codex-proxy PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_definitions(codex-proxy PRIVATE UNICODE _UNICODE)
    add_dependencies(codex-proxy codex_proxy)
endif()

if(BUILD_BENCHMARKS)
    add_executable(proxy_bench tests/benchmark_proxy.cpp)
    target_include_directories(proxy_bench PRIVATE src "${THIRD_PARTY_JSON_INCLUDE}")
    target_link_libraries(proxy_bench PRIVATE ws2_32)
endif()

if(BUILD_TESTS)
    enable_testing()

    function(codex_add_unit_test target_name source_file)
        add_executable(${target_name} "${source_file}")
        target_include_directories(${target_name} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/src"
            "${THIRD_PARTY_JSON_INCLUDE}"
        )
        if(ARGN)
            target_link_libraries(${target_name} PRIVATE ${ARGN})
        endif()
        add_test(NAME ${target_name} COMMAND ${target_name})
    endfunction()

    codex_add_unit_test(ipv6_parser_tests          "tests/test_ipv6_parser.cpp"          ws2_32)
    codex_add_unit_test(process_name_tests         "tests/test_process_name.cpp")
    codex_add_unit_test(codex_launcher_logic_tests "tests/test_codex_launcher_logic.cpp")
    codex_add_unit_test(load_status_tests          "tests/test_load_status.cpp")
    codex_add_unit_test(udp_policy_tests           "tests/test_udp_policy.cpp")
    codex_add_unit_test(udp_associate_backoff_tests "tests/test_udp_associate_backoff.cpp")
    codex_add_unit_test(socket_family_tests        "tests/test_socket_family.cpp"        ws2_32)
    codex_add_unit_test(local_target_policy_tests  "tests/test_local_target_policy.cpp"  ws2_32)
    codex_add_unit_test(proxy_auth_tests           "tests/test_proxy_auth.cpp"           ws2_32)
    codex_add_unit_test(native_hook_logic_tests    "tests/test_native_hook_logic.cpp")
    foreach(group policy transport runtime udp_io log connect)
        codex_add_unit_test(${group}_properties "tests/test_${group}_properties.cpp" ws2_32)
        target_compile_definitions(${group}_properties PRIVATE _CRT_SECURE_NO_WARNINGS)
        set_tests_properties(${group}_properties PROPERTIES TIMEOUT 45 LABELS "properties")
    endforeach()
    set_target_properties(log_properties PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/log-test-bin")
    target_sources(udp_io_properties PRIVATE src/intercept/UdpIntercept.cpp src/intercept/InterceptState.cpp)
    target_include_directories(connect_properties PRIVATE "${THIRD_PARTY_MINHOOK_DIR}/include")
    target_sources(connect_properties PRIVATE src/intercept/TcpIntercept.cpp
        src/intercept/UdpIntercept.cpp src/intercept/InterceptState.cpp ${MINHOOK_SOURCES})
    if(VERIFY_MODELS)
        find_package(Python3 COMPONENTS Interpreter REQUIRED)
        add_test(NAME invariant_models COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/prove_invariants.py")
        set_tests_properties(invariant_models PROPERTIES TIMEOUT 90 LABELS "models")
    endif()

    add_executable(userenv_shim_tests "tests/test_userenv_shim.cpp")
    set_target_properties(userenv_shim_tests PROPERTIES OUTPUT_NAME "codex")
    add_dependencies(userenv_shim_tests userenv codex_proxy)
    add_test(NAME userenv_shim_tests COMMAND userenv_shim_tests "$<TARGET_FILE:userenv>")

    add_executable(userenv_shim_non_codex_tests "tests/test_userenv_shim_non_codex.cpp")
    set_target_properties(userenv_shim_non_codex_tests PROPERTIES OUTPUT_NAME "other_tool")
    add_dependencies(userenv_shim_non_codex_tests userenv codex_proxy)
    add_test(NAME userenv_shim_non_codex_tests COMMAND userenv_shim_non_codex_tests "$<TARGET_FILE:userenv>")

    add_executable(cmdline_hook_live_tests "tests/test_cmdline_hook_live.cpp")
    set_target_properties(cmdline_hook_live_tests PROPERTIES OUTPUT_NAME "ChatGPT")
    add_dependencies(cmdline_hook_live_tests codex_proxy)
    add_test(NAME cmdline_hook_live_tests COMMAND cmdline_hook_live_tests "$<TARGET_FILE:codex_proxy>" --single-argument codex://test-uri)
endif()
