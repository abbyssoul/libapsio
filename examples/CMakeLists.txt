# Build examples

add_executable(mock-9p EXCLUDE_FROM_ALL mock-9p.cpp)
target_link_libraries(mock-9p PRIVATE ${PROJECT_NAME})

add_custom_target(examples
    DEPENDS mock-9p)
