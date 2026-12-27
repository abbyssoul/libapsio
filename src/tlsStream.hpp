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
 * libapsio: TLS on a socket that the kernel can encrypt for. Linux only: elsewhere it is the stream of Asio.
 *	@file		src/tlsStream.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSSTREAM_HPP
#define APSIO_SRC_TLSSTREAM_HPP

#include "whenReady.hpp"

#include <solace/utils.hpp>

#include <asio/associated_allocator.hpp>
#include <asio/bind_allocator.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/ssl.hpp>

#include <memory>


namespace apsio {
namespace impl {

#if defined(__linux__)

/**
 * A TLS connection of a gateway, with a part of the interface of asio::ssl::stream. OpenSSL works on the socket
 * itself here, while Asio's stream encrypts in memory. That is what lets OpenSSL give the keys to the kernel once the
 * handshake is done, if the context allows that, and the kernel supports it. Then the kernel encrypts what is sent to
 * the socket, so files can be sent without copying them. Otherwise OpenSSL goes on to do it.
 *
 * It has to stay where it is, and open or closed but not destroyed, until the handlers of its operations were called.
 */
struct TlsStream {
	/// Memory that OpenSSL has for a connection, in bytes. Measured, @see TestTlsFiles.memoryOfSessionsIsCounted
	static constexpr size_t OwnMemory = 33 * 1024;

	using next_layer_type = asio::ip::tcp::socket;
	using lowest_layer_type = next_layer_type::lowest_layer_type;
	using executor_type = next_layer_type::executor_type;

	/// @throws std::bad_alloc if there is no memory for the state of the connection.
	TlsStream(next_layer_type&& connection, asio::ssl::context& context);

	executor_type get_executor() noexcept { return _socket.get_executor(); }

	next_layer_type&		next_layer() noexcept { return _socket; }
	next_layer_type const&	next_layer() const noexcept { return _socket; }
	lowest_layer_type&		lowest_layer() noexcept { return _socket.lowest_layer(); }

	SSL* native_handle() noexcept { return _ssl.get(); }

	/// Whether the kernel encrypts what is sent to the socket. Only then may anything be sent past this stream.
	bool sendsInKernel() const noexcept { return _sendsInKernel; }

	/// Whether the kernel decrypts what is received from the socket.
	bool receivesInKernel() const noexcept { return _receivesInKernel; }

	/// Whether another process can go on with the socket: the kernel does all the work, and nothing was received yet.
	bool canBeHandedOver() const noexcept {
		return _sendsInKernel && _receivesInKernel && SSL_has_pending(_ssl.get()) == 0;
	}

	template <typename Handler>
	void
	async_handshake(asio::ssl::stream_base::handshake_type type, Handler&& handler) {
		auto operation = [this, type](size_t&, asio::error_code& ec) { return handshake(type, ec); };
		auto const allocator = asio::get_associated_allocator(handler);
		auto withoutSize = [handler = Solace::fwd<Handler>(handler)](asio::error_code const& ec, size_t) mutable {
			handler(ec);
		};
		beginWhenReady(_socket, operation, asio::bind_allocator(allocator, Solace::mv(withoutSize)));
	}

	template <typename Buffers, typename Handler>
	void
	async_read_some(Buffers const& buffers, Handler&& handler) {
		auto const buffer = firstOf<asio::mutable_buffer>(buffers);
		auto operation = [this, buffer](size_t& size, asio::error_code& ec) { return read(buffer, size, ec); };
		beginWhenReady(_socket, operation, Solace::fwd<Handler>(handler));
	}

	template <typename Buffers, typename Handler>
	void
	async_write_some(Buffers const& buffers, Handler&& handler) {
		auto const buffer = firstOf<asio::const_buffer>(buffers);
		auto operation = [this, buffer](size_t& size, asio::error_code& ec) { return write(buffer, size, ec); };
		beginWhenReady(_socket, operation, Solace::fwd<Handler>(handler));
	}

private:
	struct Deleter {
		void operator() (SSL* ssl) const noexcept { SSL_free(ssl); }
	};

	/// These do what is possible without waiting. If that is not all, they have to be called again in the same way.
	Next handshake(asio::ssl::stream_base::handshake_type type, asio::error_code& ec) noexcept;
	Next read(asio::mutable_buffer buffer, size_t& size, asio::error_code& ec) noexcept;
	Next write(asio::const_buffer buffer, size_t& size, asio::error_code& ec) noexcept;

	/// What the result of a function of OpenSSL means. Call it right after that.
	Next resultOf(int result, asio::error_code& ec) noexcept;

	next_layer_type					_socket;
	std::unique_ptr<SSL, Deleter>	_ssl;
	bool							_sendsInKernel{false};
	bool							_receivesInKernel{false};
};

#else

struct TlsStream : public asio::ssl::stream<asio::ip::tcp::socket> {
	TlsStream(asio::ip::tcp::socket&& connection, asio::ssl::context& context)
		: asio::ssl::stream<asio::ip::tcp::socket>{Solace::mv(connection), context}
	{}

	/// Memory for a connection, in bytes: Asio has two buffers of 17 KiB besides what OpenSSL has.
	static constexpr size_t OwnMemory = 62 * 1024;

	static constexpr bool sendsInKernel() noexcept { return false; }
	static constexpr bool receivesInKernel() noexcept { return false; }
	static constexpr bool canBeHandedOver() noexcept { return false; }
};

#endif  // __linux__

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSSTREAM_HPP
