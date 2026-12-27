set(SOURCE_FILES
    systemErrorDomain.cpp
    auth.cpp
    authFile.cpp
    asyncConnectionListener.cpp
    asyncServerSession.cpp
    changeFeed.cpp
    handOver.cpp
    hostAccounts.cpp
    lockTable.cpp
    log.cpp
    metrics.cpp
    buffers.cpp
    pipes.cpp
    protocol.cpp
    protocolConvert.cpp
    sendGate.cpp
    server.cpp
    simpleServer.cpp
    socketPeer.cpp
    )

if (APSIO_WITH_TLS)
  list(APPEND SOURCE_FILES forwardedSession.cpp tls.cpp tlsConnection.cpp tlsHandshake.cpp tlsRecords.cpp tlsSocket.cpp)
endif()

add_library(${PROJECT_NAME} ${SOURCE_FILES})
target_compile_features(${PROJECT_NAME} PUBLIC cxx_std_23)
target_include_directories(${PROJECT_NAME} PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# Private headers shared between library sources (not installed).
target_include_directories(${PROJECT_NAME} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(${PROJECT_NAME} PUBLIC libstyxe::libstyxe libkasofs::libkasofs libsolace::libsolace asio::asio)
# Unix sockets need Windows 10. Users of the library need the same value: Asio is configured by it.
target_compile_definitions(${PROJECT_NAME} PUBLIC $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0A00>)
if (APSIO_WITH_TLS)
  target_compile_definitions(${PROJECT_NAME} PRIVATE APSIO_WITH_TLS)
  target_link_libraries(${PROJECT_NAME} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

install(TARGETS ${PROJECT_NAME}
        PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
