cmake_minimum_required(VERSION 3.21)
project(native_keychain VERSION 0.1.2 LANGUAGES CXX)

include(cmake/ReproducibleBuild.cmake)

option(NATIVE_KEYCHAIN_BUILD_TESTS "Build validation and integration tests" ${PROJECT_IS_TOP_LEVEL})
option(NATIVE_KEYCHAIN_ENABLE_SANITIZERS "Instrument with ASan and UBSan" OFF)
option(NATIVE_KEYCHAIN_ENABLE_TSAN "Instrument with TSan" OFF)
option(NATIVE_KEYCHAIN_REQUIRE_Z3 "Require Python Z3 bindings for formal proofs" OFF)

if(NATIVE_KEYCHAIN_ENABLE_SANITIZERS AND NATIVE_KEYCHAIN_ENABLE_TSAN)
    message(FATAL_ERROR "Choose either ASan+UBSan or TSan")
endif()

set(_sources
    src/secure_bytes.cpp
    src/base64.cpp
    src/memory_backend.cpp
)

if(WIN32)
    list(APPEND _sources src/backend_windows.cpp)
elseif(APPLE)
    list(APPEND _sources src/backend_macos.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    list(APPEND _sources src/backend_linux.cpp)
else()
    list(APPEND _sources src/backend_stub.cpp)
endif()

add_library(native_keychain STATIC ${_sources})
add_library(native_keychain::native_keychain ALIAS native_keychain)

target_compile_features(native_keychain PUBLIC cxx_std_23)
target_include_directories(native_keychain
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:include>"
)
set_target_properties(native_keychain PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_EXTENSIONS OFF
)

if(MSVC)
    target_compile_options(native_keychain PRIVATE /W4 /permissive-)
else()
    target_compile_options(native_keychain PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()

if(WIN32)
    target_compile_definitions(native_keychain PRIVATE NOMINMAX)
    target_link_libraries(native_keychain PUBLIC crypt32 advapi32)
elseif(APPLE)
    target_link_libraries(native_keychain PUBLIC "-framework Security" "-framework CoreFoundation")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBSECRET REQUIRED IMPORTED_TARGET libsecret-1>=0.19)
    pkg_check_modules(GIO REQUIRED IMPORTED_TARGET gio-2.0)
    target_link_libraries(native_keychain PRIVATE PkgConfig::LIBSECRET PkgConfig::GIO)
endif()

if(NATIVE_KEYCHAIN_ENABLE_SANITIZERS OR NATIVE_KEYCHAIN_ENABLE_TSAN)
    if(MSVC)
        message(FATAL_ERROR "Sanitizers require GCC or Clang")
    endif()
    if(NATIVE_KEYCHAIN_ENABLE_TSAN)
        set(_san -fsanitize=thread)
    else()
        set(_san -fsanitize=address,undefined -fno-sanitize-recover=all)
    endif()
    target_compile_options(native_keychain PUBLIC ${_san} -fno-omit-frame-pointer)
    target_link_options(native_keychain PUBLIC ${_san})
endif()

if(NATIVE_KEYCHAIN_BUILD_TESTS OR NATIVE_KEYCHAIN_REQUIRE_Z3)
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
        execute_process(
            COMMAND "${Python3_EXECUTABLE}" -c "import z3"
            RESULT_VARIABLE _z3_rc
            OUTPUT_QUIET ERROR_QUIET
        )
    endif()
    if(NATIVE_KEYCHAIN_REQUIRE_Z3 AND NOT _z3_rc STREQUAL "0")
        message(FATAL_ERROR "NATIVE_KEYCHAIN_REQUIRE_Z3 requires Python 3 and z3-solver")
    endif()
endif()

if(NATIVE_KEYCHAIN_BUILD_TESTS)
    enable_testing()
    find_package(Threads REQUIRED)

    add_executable(test_keychain_core tests/test_core.cpp)
    target_link_libraries(test_keychain_core PRIVATE native_keychain::native_keychain Threads::Threads)
    add_test(NAME keychain_core COMMAND test_keychain_core)
    set_tests_properties(keychain_core PROPERTIES TIMEOUT 60)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
        find_program(DBUS_DAEMON_EXECUTABLE dbus-daemon)
        if(DBUS_DAEMON_EXECUTABLE)
            add_executable(test_linux_dbus tests/test_linux_dbus.cpp)
            target_link_libraries(test_linux_dbus PRIVATE
                native_keychain::native_keychain PkgConfig::GIO Threads::Threads)
            target_compile_definitions(test_linux_dbus PRIVATE
                NATIVE_KEYCHAIN_DBUS_DAEMON="${DBUS_DAEMON_EXECUTABLE}"
                NATIVE_KEYCHAIN_DBUS_CONF="${CMAKE_CURRENT_SOURCE_DIR}/tests/dbus-session.conf"
            )
            add_test(NAME keychain_linux_dbus COMMAND test_linux_dbus)
            add_test(NAME keychain_linux_dbus_kwallet5 COMMAND test_linux_dbus 5)
            add_test(NAME keychain_linux_dbus_early6 COMMAND test_linux_dbus 6 shared)
            set(_dbus_tests keychain_linux_dbus keychain_linux_dbus_kwallet5 keychain_linux_dbus_early6)
            set_tests_properties(${_dbus_tests} PROPERTIES TIMEOUT 60)
            if(NATIVE_KEYCHAIN_ENABLE_SANITIZERS)
                # GLib GType/GDBus keeps intentional process-lifetime static allocations.
                set_tests_properties(${_dbus_tests} PROPERTIES
                    ENVIRONMENT "LSAN_OPTIONS=detect_leaks=0")
            elseif(NATIVE_KEYCHAIN_ENABLE_TSAN)
                set_tests_properties(${_dbus_tests} PROPERTIES
                    ENVIRONMENT "TSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/tests/tsan.supp")
            endif()
        else()
            message(WARNING "dbus-daemon not found; skipping keychain_linux_dbus integration test")
        endif()
    endif()

    if(_z3_rc STREQUAL "0")
        add_test(NAME keychain_z3_proofs
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/verify_keychain_z3.py")
        set_tests_properties(keychain_z3_proofs PROPERTIES TIMEOUT 180)
    endif()
endif()
