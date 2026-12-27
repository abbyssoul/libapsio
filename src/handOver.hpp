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

#include "handlerStorage.hpp"  // runsOutOfMemory
#include "log.hpp"
#include "pipes.hpp"  // NoSigPipe
#if defined(APSIO_WITH_TLS)
#include "tlsConnection.hpp"
#endif

#include <solace/utils.hpp>

#include <asio/associated_allocator.hpp>
#include <asio/bind_allocator.hpp>
#include <asio/generic/stream_protocol.hpp>
#include <asio/io_context.hpp>
#include <asio/local/stream_protocol.hpp>
#include <asio/post.hpp>

#include <array>
#include <cerrno>
#include <memory>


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


/**
 * A connection to a Unix socket that a gateway may use to hand a TLS connection over. If it does, this continues with
 * that one, and the keys that come with it. The Unix socket stays open: when the gateway closes it, the
 * connection ends too, so a gateway that is stopped, or whose user is not accepted any more, ends it as before.
 */
struct GatewaySocket {
#if defined(APSIO_WITH_TLS)
	using Connection = TlsConnection;
	using Workspace = std::shared_ptr<TlsWorkspace>;
#else
	/// Nothing can be handed over without TLS.
	struct Connection {
		static constexpr size_t OwnMemory = 0;

		asio::generic::stream_protocol::socket& next_layer() noexcept { return socket; }

		asio::generic::stream_protocol::socket socket;
	};
	using Workspace = std::shared_ptr<void>;
#endif

	using next_layer_type = asio::generic::stream_protocol::socket;
	using lowest_layer_type = next_layer_type::lowest_layer_type;
	using executor_type = next_layer_type::executor_type;

	/// @param gatewayUid The user that the gateway runs as. Others can not hand anything over.
	GatewaySocket(asio::local::stream_protocol::socket&& connection, Solace::uint32 gatewayUid, Workspace workspace,
				  Log log);

	executor_type get_executor() noexcept { return next_layer().get_executor(); }

	next_layer_type&		next_layer() noexcept { return _connection.next_layer(); }
	lowest_layer_type&		lowest_layer() noexcept { return next_layer().lowest_layer(); }

	/// The process at the other end of the Unix socket, also if it has handed another connection over.
	Auth::Peer const& peer() const noexcept { return _peer; }

	bool isGateway() const noexcept { return _isGateway; }

	/// Whether this is a connection of the network, that the gateway has handed over.
	bool isHandedOver() const noexcept { return _control.is_open(); }

	/// Memory besides this object.
	static constexpr size_t OwnMemory = Connection::OwnMemory;

	/// Whether something may be sent past this object.
	bool sendsInKernel() const noexcept {
#if defined(APSIO_WITH_TLS)
		return !isHandedOver() || _connection.sendsInKernel();
#else
		return true;
#endif
	}

	/// Whether another thread may send while this one receives.
	bool canSendFromThread() const noexcept { return sendsInKernel(); }

	asio::error_code
	sendFromThread(PipedMessage& message, int socket) noexcept {
#if defined(APSIO_WITH_TLS)
		if (isHandedOver()) {
			return _connection.sendFromThread(message, socket);
		}
#endif
		return message.sendTo(socket);
	}

	static bool isEndOfStream([[maybe_unused]] asio::error_code const& ec) noexcept {
#if defined(APSIO_WITH_TLS)
		return Connection::isEndOfStream(ec);
#else
		return false;
#endif
	}

	/// Find out what the peer wants. The handler has to keep this object alive.
	template <typename Handler>
	void
	asyncAccept(Handler&& handler) {
		auto const allocator = asio::get_associated_allocator(handler);
		if (!_isGateway) {
			// The executor of a socket can stand for any other, and does not use the allocator
			auto& iocontext = static_cast<asio::io_context&>(get_executor().context());
			asio::post(iocontext, asio::bind_allocator(allocator, [handler = Solace::fwd<Handler>(handler)]() mutable {
				handler(asio::error_code{});
			}));
			return;
		}

		next_layer().async_wait(asio::socket_base::wait_read,
							   asio::bind_allocator(allocator, [this, handler = Solace::fwd<Handler>(handler)]
															   (asio::error_code ec) mutable {
			if (!ec && runsOutOfMemory([&]() { ec = takeConnection(); })) {
				ec = asio::error::no_memory;
			}
			handler(ec);
		}));
	}

	void identifyPeer() noexcept {}  // Known from the beginning

	void close(asio::error_code& ec) {
		auto const guard = NoSigPipe{};  // As with TlsSocket::close
		next_layer().close(ec);
		if (_control.is_open()) {
			_control.close(ec);
		}
	}

	template <typename Buffers, typename Handler>
	void
	async_read_some(Buffers const& buffers, Handler&& handler) {
#if defined(APSIO_WITH_TLS)
		if (isHandedOver()) {
			_connection.async_read_some(buffers, Solace::fwd<Handler>(handler));
			return;
		}
#endif
		next_layer().async_read_some(buffers, Solace::fwd<Handler>(handler));
	}

	template <typename Buffers, typename Handler>
	void
	async_write_some(Buffers const& buffers, Handler&& handler) {
#if defined(APSIO_WITH_TLS)
		if (isHandedOver()) {
			_connection.async_write_some(buffers, Solace::fwd<Handler>(handler));
			return;
		}
#endif
		next_layer().async_write_some(buffers, Solace::fwd<Handler>(handler));
	}

private:
	/// Continue with the connection that was handed over, if there is one.
	asio::error_code takeConnection();

	/// End the connection when the gateway does so.
	void watchGateway();

	Connection				_connection;
	next_layer_type			_control;  //!< The Unix socket, once another connection has taken its place
	Auth::Peer				_peer;
	bool					_isGateway;
	Log						_log;
	std::shared_ptr<void>	_lifetime{std::make_shared<char>()};
};


/// Stands for Unix sockets that a gateway may connect to.
struct GatewayProtocol {
	using acceptor = asio::local::stream_protocol::acceptor;
	using socket = GatewaySocket;
};

}  // namespace impl
}  // namespace apsio

#endif  // __linux__
#endif  // APSIO_SRC_HANDOVER_HPP
