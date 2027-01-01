set(TEST_SOURCE_FILES
        ci/teamcity_messages.cpp
        ci/teamcity_gtest.cpp
        main_gtest.cpp
        test_auth.cpp
        test_buffers.cpp
        test_clock.cpp
        test_handshakeGate.cpp
        test_hostAccounts.cpp
        test_keepAlive.cpp
        test_lockTable.cpp
        test_log.cpp
        test_reactor.cpp
        test_regularFs.cpp
        test_sendGate.cpp
        test_server.cpp
        test_session.cpp
        test_socketPeer.cpp
    )

if (APSIO_WITH_TLS)
  list(APPEND TEST_SOURCE_FILES test_tls.cpp test_tlsHandshake.cpp test_tlsRecords.cpp)
endif()

find_package(GTest REQUIRED)

add_executable(test_${PROJECT_NAME} EXCLUDE_FROM_ALL ${TEST_SOURCE_FILES})

# Tests exercise private implementation headers. These have to be compiled in the same way as in the library.
set(ASIO_DEFINITIONS $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0A00> $<$<BOOL:${APSIO_ASIO_REACTOR}>:APSIO_ASIO_REACTOR>)
target_include_directories(test_${PROJECT_NAME} PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_compile_definitions(test_${PROJECT_NAME} PRIVATE ${ASIO_DEFINITIONS})
if (APSIO_WITH_TLS)
  target_compile_definitions(test_${PROJECT_NAME} PRIVATE APSIO_WITH_TLS)  # Some of these depend on it
endif()
# The filesystem driver of the mock-9p example is tested too.
target_include_directories(test_${PROJECT_NAME} PRIVATE ${PROJECT_SOURCE_DIR}/examples)

target_link_libraries(test_${PROJECT_NAME}
    ${PROJECT_NAME}
    asio::asio
    GTest::gtest
    $<$<PLATFORM_ID:Linux>:rt>
    $<$<BOOL:${APSIO_WITH_TLS}>:OpenSSL::SSL>
    )

# Windows has no RPATH: put the library DLL next to the test so the loader finds it.
# A missing DLL raises a "DLL not found" system dialog, which blocks forever on a CI runner.
get_target_property(LIBRARY_TYPE ${PROJECT_NAME} TYPE)
if (WIN32 AND LIBRARY_TYPE STREQUAL "SHARED_LIBRARY")
  add_custom_command(TARGET test_${PROJECT_NAME} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      $<TARGET_FILE:${PROJECT_NAME}> $<TARGET_FILE_DIR:test_${PROJECT_NAME}>)
endif()

add_test(
    NAME test_${PROJECT_NAME}
    COMMAND test_${PROJECT_NAME}
    )

# Fault injection replaces the allocation functions of a program and must not affect other tests.
set(ALLOCATION_TESTS test_bufferAllocation)
if (NOT WIN32)
  list(APPEND ALLOCATION_TESTS test_serverAllocation test_threadAllocation)
endif()
if (APSIO_WITH_TLS)
  list(APPEND ALLOCATION_TESTS test_tlsRecordAllocation)
endif()

foreach (ALLOCATION_TEST ${ALLOCATION_TESTS})
  add_executable(${ALLOCATION_TEST} EXCLUDE_FROM_ALL ${ALLOCATION_TEST}.cpp)
  target_include_directories(${ALLOCATION_TEST} PRIVATE ${PROJECT_SOURCE_DIR}/src ${PROJECT_SOURCE_DIR}/examples)
  target_link_libraries(${ALLOCATION_TEST} PRIVATE ${PROJECT_NAME} asio::asio)
  target_compile_definitions(${ALLOCATION_TEST} PRIVATE ${ASIO_DEFINITIONS})
  # Asio does not use operator new for its handlers. Only the GNU linkers can redirect what it uses.
  # In a shared library, that would be the wrong program.
  if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT LIBRARY_TYPE STREQUAL "SHARED_LIBRARY")
    target_link_options(${ALLOCATION_TEST} PRIVATE "LINKER:--wrap=aligned_alloc")
    target_compile_definitions(${ALLOCATION_TEST} PRIVATE APSIO_WRAPS_ALIGNED_ALLOC)
  endif()
  add_dependencies(test_${PROJECT_NAME} ${ALLOCATION_TEST})
  add_test(NAME ${ALLOCATION_TEST} COMMAND ${ALLOCATION_TEST})
  # Memory comes from the replaced operator new, but is freed by that of the sanitizer if a library is linked differently
  set_tests_properties(${ALLOCATION_TEST} PROPERTIES ENVIRONMENT "ASAN_OPTIONS=alloc_dealloc_mismatch=0")
endforeach()
if (NOT WIN32 AND APSIO_WITH_TLS)
  target_compile_definitions(test_serverAllocation PRIVATE APSIO_WITH_TLS)
  target_link_libraries(test_serverAllocation PRIVATE OpenSSL::SSL)
endif()
if (APSIO_WITH_TLS)
  target_link_libraries(test_tlsRecordAllocation PRIVATE OpenSSL::Crypto)
endif()
# With a shared library, its internals have to be part of the test
target_sources(test_bufferAllocation PRIVATE ../src/buffers.cpp ../src/sendGate.cpp)

# The tests of TLS once more, with a kernel that can not change keys. A sanitizer has to be the first library
if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND APSIO_WITH_TLS AND NOT SANITIZE AND NOT CMAKE_CXX_FLAGS MATCHES "fsanitize")
  add_library(oldKernel MODULE EXCLUDE_FROM_ALL oldKernel.cpp)
  target_link_libraries(oldKernel PRIVATE ${CMAKE_DL_LIBS})
  add_dependencies(test_${PROJECT_NAME} oldKernel)
  add_test(NAME test_oldKernel COMMAND test_${PROJECT_NAME} --gtest_filter=*Tls*:*Forwarding*)
  set_tests_properties(test_oldKernel PROPERTIES ENVIRONMENT "LD_PRELOAD=$<TARGET_FILE:oldKernel>")
endif()

# Not a test by itself: the server for test/vm/run.sh
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(device-9p EXCLUDE_FROM_ALL vm/device-9p.cpp)
  target_include_directories(device-9p PRIVATE ${PROJECT_SOURCE_DIR}/examples ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(device-9p PRIVATE ${PROJECT_NAME})
endif()
