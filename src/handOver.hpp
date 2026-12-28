/*
*  Copyright (C) 2026 Ivan Ryabov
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
 * libapsio: a connection that a gateway passes to the server of a user, instead of copying everything. Linux only.
 *	@file		src/handOver.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_HANDOVER_HPP
#define APSIO_SRC_HANDOVER_HPP

#if defined(__linux__)

#include "apsio/server.hpp"

#if defined(APSIO_WITH_TLS)
#include "socket.hpp"
#include "tlsLink.hpp"
#endif

#include <asio/error_code.hpp>

#include <array>


namespace apsio {
namespace impl {

/**
 * What a gateway sends together with a connection, before the secrets of that, and what a server answers if it has taken
 * it. It is not a 9P message, as its size is zero: a server that does not know it closes the Unix socket. Then the
 * gateway copies. The last character is that of the version. In the first, the kernel had the keys.
 */
constexpr std::array<char, 8> HandOverMessage{{'\0', '\0', '\0', '\0', 'T', 'L', 'S', '2'}};

#if defined(APSIO_WITH_TLS)
/**
 * Offer a TLS connection to the server at the other end of a Unix socket. That can read all of it from then on, so it
 * has to be the one that the user would be connected to anyway.
 * @param socket Unix socket that nothing was sent to yet.
 * @param arrived As many bytes as the secrets tell.
 */
asio::error_code
sendConnection(int socket, int connection, TlsSecrets const& secrets, Solace::MemoryView arrived) noexcept;
#endif


#if defined(APSIO_WITH_TLS)
/**
 * Take a connection that a gateway hands over. The Unix socket has to stay open: when the gateway closes it, the
 * connection ends too, so a gateway that is stopped, or whose user is not accepted any more, ends it as before.
 * @param socket Unix socket of the gateway, which has something to receive.
 * @param connection Stays closed if the gateway sends messages of the client instead.
 * @param arrived Room for TlsRecord::MaxSize bytes. Set to those that have arrived, still encrypted.
 */
asio::error_code
takeConnection(NativeSocket				  socket,
			   Socket&					  connection,
			   TlsSecrets&				  secrets,
			   Solace::MutableMemoryView& arrived) noexcept;

/// Tell the gateway that it must not use the keys any more. Nothing may be sent to the client before that.
asio::error_code
confirmHandOver(NativeSocket socket) noexcept;
#endif

}  // namespace impl
}  // namespace apsio

#endif  // __linux__
#endif  // APSIO_SRC_HANDOVER_HPP
