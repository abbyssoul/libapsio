set(SOURCE_FILES
    systemErrorDomain.cpp
    auth.cpp
    authFile.cpp
    asyncConnectionListener.cpp
    asyncServerSession.cpp
    lockTable.cpp
    server.cpp
    simpleServer.cpp
    )

if (APSIO_WITH_TLS)
  list(APPEND SOURCE_FILES forwardedSession.cpp tls.cpp)
endif()

add_library(${PROJECT_NAME} ${SOURCE_FILES})
target_compile_features(${PROJECT_NAME} PUBLIC cxx_std_17)
target_include_directories(${PROJECT_NAME} PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# Private headers shared between library sources (not installed).
target_include_directories(${PROJECT_NAME} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(${PROJECT_NAME} PUBLIC libstyxe::libstyxe libkasofs::libkasofs libsolace::libsolace asio::asio)
if (APSIO_WITH_TLS)
  target_compile_definitions(${PROJECT_NAME} PRIVATE APSIO_WITH_TLS)
  target_link_libraries(${PROJECT_NAME} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

install(TARGETS ${PROJECT_NAME}
        PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
