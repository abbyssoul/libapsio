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
 * libapsio: a socket without Asio. No call waits.
 *	@file		src/socket.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_SOCKET_HPP
#define APSIO_SRC_SOCKET_HPP

#include <solace/memoryView.hpp>
#include <solace/mutableMemoryView.hpp>
#include <solace/utils.hpp>

#include <asio/detail/socket_types.hpp>  // socket_type
#include <asio/error.hpp>
#include <asio/error_code.hpp>

#include <utility>  // std::exchange


namespace apsio::impl {

using NativeSocket = asio::detail::socket_type;


/// Whether an error only means that there is nothing to receive, or no room to send, for now.
inline bool
isBusy(asio::error_code const& ec) noexcept {
	return ec == asio::error::would_block || ec == asio::error::try_again;
}


/// Owns a socket in non-blocking mode, which is connected or listens.
struct Socket {
	static constexpr NativeSocket None = asio::detail::invalid_socket;

	Socket() noexcept = default;
	explicit Socket(NativeSocket socket) noexcept
		: _socket{socket}
	{}

	~Socket() { close(); }

	Socket(Socket const&) = delete;
	Socket& operator= (Socket const&) = delete;

	Socket(Socket&& rhs) noexcept
		: _socket{rhs.release()}
	{}

	Socket& operator= (Socket&& rhs) noexcept {
		std::swap(_socket, rhs._socket);
		return *this;
	}

	bool isOpen() const noexcept { return _socket != None; }

	NativeSocket native() const noexcept { return _socket; }

	NativeSocket release() noexcept { return std::exchange(_socket, None); }

	/// @return Number of bytes that have arrived. At the end of the stream the error is eof.
	size_t receive(Solace::MutableMemoryView dest, asio::error_code& ec) const noexcept;

	/// @return Number of bytes that the socket has taken. If that is not all, the error can still be none.
	size_t send(Solace::MemoryView data, asio::error_code& ec) const noexcept;

	/// End the connection, but keep the descriptor.
	void shutdown() const noexcept;

	/// Have the system forget the connection when it is closed, with all data that is on its way.
	void resetOnClose() const noexcept;

	void close() noexcept;

private:
	NativeSocket	_socket{None};
};


/// Receive what there is without waiting. @see Socket::receive
size_t receiveSome(NativeSocket socket, Solace::MutableMemoryView dest, asio::error_code& ec) noexcept;

/// Send what is possible without waiting. @see Socket::send
size_t sendSome(NativeSocket socket, Solace::MemoryView data, asio::error_code& ec) noexcept;

/// Whether there is something to receive, which can be the end of the stream or an error.
bool hasArrived(NativeSocket socket) noexcept;

/// Whether the peer sends no more, even if there is something to receive before that. False if that can not be told.
bool hasPeerLeft(NativeSocket socket) noexcept;

/**
 * Make a stream socket with an address of its own, in non-blocking mode.
 * @param address Of a Unix socket, or for TCP.
 */
Socket bindSocket(asio::detail::socket_addr_type const& address, size_t size, asio::error_code& ec) noexcept;

/// Connect to a socket of this host. The error is a busy one if too many wait there to be accepted: try again later.
Socket connectSocket(asio::detail::socket_addr_type const& address, size_t size, asio::error_code& ec) noexcept;

/// Accept connections from now on.
asio::error_code startListening(NativeSocket socket, int backlog) noexcept;

/// Take a connection from a socket that listens. It is in non-blocking mode. The error is a busy one if there is none.
Socket acceptConnection(NativeSocket listener, asio::error_code& ec) noexcept;

/// Set an option that the socket can do without: an error is ignored.
void setOption(NativeSocket socket, int level, int option, int value) noexcept;

/// All calls for this socket return at once from now on.
asio::error_code setNonBlocking(NativeSocket socket) noexcept;

}  // namespace apsio::impl
#endif  // APSIO_SRC_SOCKET_HPP
