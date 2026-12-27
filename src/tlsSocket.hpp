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
 * libapsio: a TLS connection of a client, with its handshake
 *	@file		src/tlsSocket.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSSOCKET_HPP
#define APSIO_SRC_TLSSOCKET_HPP

#include "tls.hpp"
#include "tlsConnection.hpp"
#include "tlsHandshake.hpp"

#include <asio/ip/tcp.hpp>

#include <memory>
#include <string>


namespace apsio {
namespace impl {

/// A connection that begins with a handshake. OpenSSL does that, and is gone after it.
struct TlsSocket final : public TlsConnection {
	TlsSocket(asio::ip::tcp::socket&& connection, std::shared_ptr<TlsContext> context,
			  std::shared_ptr<TlsWorkspace> workspace)
		: TlsConnection{Solace::mv(connection), Solace::mv(workspace), context->log()}
		, _context{Solace::mv(context)}
	{}

	/// Prove who this server is, and verify the client.
	template <typename Handler>
	void
	asyncAccept(Handler&& handler) {
		auto operation = [this](size_t&, asio::error_code& ec) noexcept { return handshake(ec); };
		auto const allocator = asio::get_associated_allocator(handler);
		auto withoutSize = [handler = Solace::fwd<Handler>(handler)](asio::error_code const& ec, size_t) mutable {
			handler(ec);
		};
		beginWhenReady(next_layer(), operation, asio::bind_allocator(allocator, Solace::mv(withoutSize)));
	}

	/// Decide who encrypts, once the handshake is complete and this process goes on with the connection.
	void identifyPeer() noexcept;

	/// Name of the account that the client's certificate was issued to. Empty before the handshake.
	std::string const& user() const noexcept { return _identity.user; }

	/// Whether the client would still be the same user with other settings. False before the handshake.
	bool isAcceptedBy(TlsContext& context) { return !user().empty() && context.accepts(_identity, peerName()); }

private:
	/// Does what is possible without waiting. If that is not all, it has to be called again.
	Next handshake(asio::error_code& ec) noexcept;

	/// Go on without OpenSSL.
	asio::error_code establish() noexcept;

	std::shared_ptr<TlsContext>		_context;  //!< Until the handshake is done
	std::unique_ptr<TlsHandshake>	_handshake{};
	TlsHandshake::State				_state{TlsHandshake::State::Going};
	bool							_usesKernel{false};
	TlsIdentity						_identity{};
};


/// Stands for TLS over TCP where a protocol of Asio is expected.
struct TlsProtocol {
	using acceptor = asio::ip::tcp::acceptor;
	using socket = TlsSocket;
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSSOCKET_HPP
