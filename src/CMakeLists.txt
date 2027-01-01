set(SOURCE_FILES
    systemErrorDomain.cpp
    auth.cpp
    authFile.cpp
    changeFeed.cpp
    clock.cpp
    connection.cpp
    creationLog.cpp
    descriptorWatch.cpp
    handOver.cpp
    hostAccounts.cpp
    job.cpp
    keepAlive.cpp
    listener.cpp
    lockTable.cpp
    log.cpp
    metrics.cpp
    buffers.cpp
    pipes.cpp
    protocol.cpp
    protocolConvert.cpp
    reactor.cpp
    sendGate.cpp
    handshakeGate.cpp
    server.cpp
    session.cpp
    sessionBase.cpp
    shard.cpp
    socket.cpp
    socketPeer.cpp
    )

if (APSIO_WITH_TLS)
  list(APPEND SOURCE_FILES gatewaySession.cpp tls.cpp tlsAcceptance.cpp tlsHandshake.cpp tlsLink.cpp tlsRecords.cpp)
endif()

# Asio waits for sockets where there is no epoll. Tests can use it on Linux too, as a second opinion.
option(APSIO_ASIO_REACTOR "Wait for sockets with Asio instead of epoll" OFF)

add_library(${PROJECT_NAME} ${SOURCE_FILES})
target_compile_features(${PROJECT_NAME} PUBLIC cxx_std_23)
target_include_directories(${PROJECT_NAME} PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# Private headers shared between library sources (not installed).
target_include_directories(${PROJECT_NAME} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(${PROJECT_NAME} PUBLIC libstyxe::libstyxe libkasofs::libkasofs libsolace::libsolace
                                              PRIVATE asio::asio)
# Unix sockets need Windows 10.
target_compile_definitions(${PROJECT_NAME} PRIVATE $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0A00>)
if (APSIO_WITH_TLS)
  target_compile_definitions(${PROJECT_NAME} PRIVATE APSIO_WITH_TLS)
  target_link_libraries(${PROJECT_NAME} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

if (APSIO_ASIO_REACTOR)
  target_compile_definitions(${PROJECT_NAME} PRIVATE APSIO_ASIO_REACTOR)
endif()

install(TARGETS ${PROJECT_NAME}
        PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
