/*
*  Copyright (C) 2020 Ivan Ryabov
*
*  Licensed under the Apache License, Version 2.0 (the "License");
*  you may not use this file except in compliance with the License.
*  You may obtain a copy of the License at
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
*  Unless required by applicable law or agreed to in writing, software
*  distributed under the License is distributed on an "AS IS" BASIS,
*  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*  See the License for the specific language governing permissions and
*  limitations under the License.
*/
/*******************************************************************************
 * libapsio: socket peer identity, connection logging, and TCP acknowledgement tuning
 *	@file		src/socketPeer.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_SOCKETPEER_HPP
#define APSIO_SRC_SOCKETPEER_HPP

#include "log.hpp"

#include "apsio/server.hpp"

#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>


namespace apsio {

void logConnection(impl::Log log, asio::local::stream_protocol::socket const& channel);
void logConnection(impl::Log log, asio::ip::tcp::socket const& channel);

/// What is known about the other end of a connection.
Auth::Peer peerOf(asio::local::stream_protocol::socket& channel) noexcept;
Auth::Peer peerOf(asio::ip::tcp::socket& channel) noexcept;

namespace impl {

/// Bytes that were written to a socket and that its peer has not acknowledged, or 0 if the system does not tell.
int unacknowledgedSize(asio::detail::socket_type socket) noexcept;

#if defined(__linux__)
/// Longest delay of an acknowledgement in microseconds, TCP_DELACK_MAX_US. Few C libraries have it yet.
inline constexpr int AckDelayOption = 46;
#endif

/**
 * Acknowledge what arrives next without delay, on systems where prepareConnection can not limit the delay. The kernel
 * forgets this when data flows the other way, so it has to be asked for after each response. It helps less than a limit:
 * the kernel only does it for a few packets after a pause.
 */
void acknowledgeAtOnce(asio::detail::socket_type socket) noexcept;

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_SOCKETPEER_HPP
