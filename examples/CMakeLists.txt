# Build examples

# They serve the accounts of the host, which the library does not find on Windows
if (WIN32)
  return()
endif()

add_executable(mock-9p EXCLUDE_FROM_ALL mock-9p.cpp)
target_link_libraries(mock-9p PRIVATE ${PROJECT_NAME})

add_executable(quickstart EXCLUDE_FROM_ALL quickstart.cpp)
target_link_libraries(quickstart PRIVATE ${PROJECT_NAME})

add_custom_target(examples
    DEPENDS mock-9p quickstart)

if (APSIO_WITH_TLS)
  add_executable(tls-9p EXCLUDE_FROM_ALL tls-9p.cpp)
  target_link_libraries(tls-9p PRIVATE ${PROJECT_NAME})
  add_dependencies(examples tls-9p)
endif()
