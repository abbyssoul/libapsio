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

#include "pipes.hpp"  // PipedMessage

#include <solace/utils.hpp>

#include <asio/associated_allocator.hpp>
#include <asio/bind_allocator.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/post.hpp>
#include <asio/ssl.hpp>

#include <memory>
#include <mutex>


namespace apsio {
namespace impl {

/// Who decrypts what a client sends.
enum class Decrypts { KernelIfItCan, Library };

#if defined(__linux__)

/**
 * A TLS connection with the part of the interface of asio::ssl::stream that sessions use. OpenSSL works on the socket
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
	TlsStream(next_layer_type&& connection, asio::ssl::context& context, Decrypts who);

	executor_type get_executor() noexcept { return _socket.get_executor(); }

	next_layer_type&		next_layer() noexcept { return _socket; }
	next_layer_type const&	next_layer() const noexcept { return _socket; }
	lowest_layer_type&		lowest_layer() noexcept { return _socket.lowest_layer(); }

	SSL* native_handle() noexcept { return _ssl.get(); }

	/// Whether the kernel encrypts what is sent to the socket. Only then may anything be sent past this stream.
	bool sendsInKernel() const noexcept { return _sendsInKernel; }

	/// Whether the kernel decrypts what is received from the socket.
	bool receivesInKernel() const noexcept { return _receivesInKernel; }

	/// Whether another thread may send while this one receives. OpenSSL can not do that, so the kernel has to do both.
	bool canSendFromThread() const noexcept { return _sendsInKernel && _receivesInKernel; }

	/// Send what the socket takes of a message. This is for another thread, if canSendFromThread.
	asio::error_code sendFromThread(PipedMessage& message, int socket) noexcept;

	/// Whether another process can go on with the socket: the kernel does all the work, and nothing was received yet.
	bool canBeHandedOver() const noexcept {
		return _sendsInKernel && _receivesInKernel && SSL_has_pending(_ssl.get()) == 0;
	}

	template <typename Handler>
	void
	async_handshake(asio::ssl::stream_base::handshake_type type, Handler&& handler) {
		auto operation = [type](TlsStream& self, size_t&, asio::error_code& ec) { return self.handshake(type, ec); };
		auto const allocator = asio::get_associated_allocator(handler);
		auto withoutSize = [handler = Solace::fwd<Handler>(handler)](asio::error_code const& ec, size_t) mutable {
			handler(ec);
		};
		begin(operation, asio::bind_allocator(allocator, Solace::mv(withoutSize)));
	}

	template <typename Buffers, typename Handler>
	void
	async_read_some(Buffers const& buffers, Handler&& handler) {
		auto const buffer = firstOf<asio::mutable_buffer>(buffers);
		auto operation = [buffer](TlsStream& self, size_t& size, asio::error_code& ec) {
			return self.read(buffer, size, ec);
		};
		begin(operation, Solace::fwd<Handler>(handler));
	}

	template <typename Buffers, typename Handler>
	void
	async_write_some(Buffers const& buffers, Handler&& handler) {
		auto const buffer = firstOf<asio::const_buffer>(buffers);
		auto operation = [buffer](TlsStream& self, size_t& size, asio::error_code& ec) {
			return self.write(buffer, size, ec);
		};
		begin(operation, Solace::fwd<Handler>(handler));
	}

private:
	/// What an operation needs before it can go on.
	enum class Next { Done, Readable, Writable };

	struct Deleter {
		void operator() (SSL* ssl) const noexcept { SSL_free(ssl); }
	};

	/// These do what is possible without waiting. If that is not all, they have to be called again in the same way.
	Next handshake(asio::ssl::stream_base::handshake_type type, asio::error_code& ec) noexcept;
	Next read(asio::mutable_buffer buffer, size_t& size, asio::error_code& ec) noexcept;
	Next write(asio::const_buffer buffer, size_t& size, asio::error_code& ec) noexcept;

	/// What the result of a function of OpenSSL means. Call it right after that.
	Next resultOf(int result, asio::error_code& ec) noexcept;

	template <typename Buffer, typename Buffers>
	static Buffer
	firstOf(Buffers const& buffers) {
		for (auto it = asio::buffer_sequence_begin(buffers); it != asio::buffer_sequence_end(buffers); ++it) {
			auto const buffer = Buffer{*it};
			if (buffer.size() > 0) {
				return buffer;
			}
		}
		return {};
	}

	/// Begin an operation. Its handler is not called from here, as with every operation of Asio. All steps use the
	/// allocator of the handler, @see within.
	template <typename Operation, typename Handler>
	void
	begin(Operation operation, Handler&& handler) {
		size_t size = 0;
		asio::error_code ec;
		auto const next = operation(*this, size, ec);
		if (next != Next::Done) {
			wait(next, operation, Solace::fwd<Handler>(handler));
			return;
		}

		// The executor of a socket can stand for any other, and does not use the allocator
		auto& iocontext = static_cast<asio::io_context&>(_socket.get_executor().context());
		auto const allocator = asio::get_associated_allocator(handler);
		auto complete = [handler = Solace::fwd<Handler>(handler), ec, size]() mutable { handler(ec, size); };
		asio::post(iocontext, asio::bind_allocator(allocator, Solace::mv(complete)));
	}

	template <typename Operation, typename Handler>
	void
	wait(Next next, Operation operation, Handler&& handler) {
		auto const event = (next == Next::Readable) ? asio::socket_base::wait_read : asio::socket_base::wait_write;
		auto const allocator = asio::get_associated_allocator(handler);
		auto goOn = [this, operation, handler = Solace::fwd<Handler>(handler)](asio::error_code ec) mutable {
			size_t size = 0;
			auto const then = ec ? Next::Done : operation(*this, size, ec);
			if (then != Next::Done) {
				wait(then, operation, Solace::mv(handler));
			} else {
				handler(ec, size);
			}
		};
		_socket.async_wait(event, asio::bind_allocator(allocator, Solace::mv(goOn)));
	}

	next_layer_type					_socket;
	std::unique_ptr<SSL, Deleter>	_ssl;
	std::unique_ptr<std::mutex>		_sending{std::make_unique<std::mutex>()};  //!< Held to send, or to change keys
	bool							_sendsInKernel{false};
	bool							_receivesInKernel{false};
};

#else

struct TlsStream : public asio::ssl::stream<asio::ip::tcp::socket> {
	TlsStream(asio::ip::tcp::socket&& connection, asio::ssl::context& context, Decrypts)
		: asio::ssl::stream<asio::ip::tcp::socket>{Solace::mv(connection), context}
	{}

	/// Memory for a connection, in bytes: Asio has two buffers of 17 KiB besides what OpenSSL has.
	static constexpr size_t OwnMemory = 62 * 1024;

	static constexpr bool sendsInKernel() noexcept { return false; }
	static constexpr bool receivesInKernel() noexcept { return false; }
	static constexpr bool canSendFromThread() noexcept { return false; }
	static asio::error_code sendFromThread(PipedMessage&, int) noexcept { return asio::error::operation_not_supported; }
	static constexpr bool canBeHandedOver() noexcept { return false; }
};

#endif  // __linux__

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSSTREAM_HPP
