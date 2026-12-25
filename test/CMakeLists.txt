set(TEST_SOURCE_FILES
        ci/teamcity_messages.cpp
        ci/teamcity_gtest.cpp
        main_gtest.cpp
        test_auth.cpp
        test_buffers.cpp
        test_hostAccounts.cpp
        test_lockTable.cpp
        test_regularFs.cpp
        test_server.cpp
        test_session.cpp
    )

if (APSIO_WITH_TLS)
  list(APPEND TEST_SOURCE_FILES test_tls.cpp)
endif()

find_package(GTest REQUIRED)

add_executable(test_${PROJECT_NAME} EXCLUDE_FROM_ALL ${TEST_SOURCE_FILES})

# Tests exercise private implementation headers.
target_include_directories(test_${PROJECT_NAME} PRIVATE ${PROJECT_SOURCE_DIR}/src)
# The filesystem driver of the mock-9p example is tested too.
target_include_directories(test_${PROJECT_NAME} PRIVATE ${PROJECT_SOURCE_DIR}/examples)

target_link_libraries(test_${PROJECT_NAME}
    ${PROJECT_NAME}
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

# Fault injection replaces global operator new and must not affect other tests.
add_executable(test_bufferAllocation EXCLUDE_FROM_ALL test_bufferAllocation.cpp ../src/buffers.cpp)
target_include_directories(test_bufferAllocation PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(test_bufferAllocation PRIVATE ${PROJECT_NAME})
# Asio does not use operator new for its handlers. Only the GNU linkers can redirect what it uses.
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_options(test_bufferAllocation PRIVATE "LINKER:--wrap=aligned_alloc")
  target_compile_definitions(test_bufferAllocation PRIVATE APSIO_WRAPS_ALIGNED_ALLOC)
endif()
add_dependencies(test_${PROJECT_NAME} test_bufferAllocation)
add_test(NAME test_bufferAllocation COMMAND test_bufferAllocation)
