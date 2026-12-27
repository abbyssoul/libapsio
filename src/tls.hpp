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
 * libapsio: mutual TLS: the connection, and who the certificate of a client belongs to
 *	@file		apsio/impl/tls.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLS_HPP
#define APSIO_SRC_TLS_HPP

#include "log.hpp"
#include "pipes.hpp"  // NoSigPipe
#include "tlsStream.hpp"

#include "apsio/server.hpp"

#include <asio/ip/tcp.hpp>
#include <asio/ssl.hpp>

#include <map>
#include <memory>
#include <string>
#include <string_view>


namespace apsio {

namespace impl {

/**
 * What a listener needs to accept TLS connections, and to tell whose certificate a client has. It does not change once
 * it is made: to read the files again, make another one.
 */
struct TlsContext {
	/**
	 * Read the files of a configuration.
	 * @return An error if any of them can not be used, or if there is no way to verify clients. The log has the details.
	 */
	static Result<std::shared_ptr<TlsContext>>
	make(TlsConfig const& config, Log log);

	TlsContext(TlsContext const&) = delete;
	TlsContext& operator= (TlsContext const&) = delete;

	asio::ssl::context& sslContext() noexcept { return _context; }

	/// Whether the kernel is to encrypt, if it can.
	bool usesKernel() const noexcept { return _usesKernel; }

	Log const& log() const noexcept { return _log; }

	/**
	 * Name of the account that a client's certificate was issued to.
	 * The client must have proven to have its key: this only decides if the certificate is good.
	 * @param certificate Certificate of the client.
	 * @param chain Other certificates it has sent, or nullptr.
	 * @param log Where to explain a refusal.
	 * @return The name, or an empty string if the certificate is not accepted.
	 */
	std::string
	userOf(X509* certificate, STACK_OF(X509)* chain, Log log) const;

	/// As above. @param certificates That of the client and then the others, as TlsEstablished has them.
	std::string
	userOf(std::string_view certificates, Log log) const;

private:
	TlsContext(std::string domain, Log const& log);

	/// Called by OpenSSL during a handshake, instead of its own verification.
	static int verifyPeer(X509_STORE_CTX* verification, void* self);

	/// Decide on a certificate with a verification that has been set up for it.
	std::string
	verify(X509* certificate, X509_STORE_CTX* verification, Log log) const;

	asio::ssl::context					_context;
	std::string							_domain;  //!< Of the email addresses of users
	std::map<std::string, std::string>	_pinnedKeys;  //!< SHA-256 of a public key -> user
	bool								_hasAuthorities{false};
	bool								_usesKernel{false};
	Log									_log;
};


/// A connection of a gateway. The kernel gets the keys of both directions, so that another process can have it.
struct ForwardedTlsSocket final : public TlsStream {
	using Base = TlsStream;

	ForwardedTlsSocket(asio::ip::tcp::socket&& connection, std::shared_ptr<TlsContext> context)
		: Base{Solace::mv(connection), context->sslContext()}
		, _tls{Solace::mv(context)}
	{}

	/// Prove who this server is, and verify the client.
	template <typename Handler>
	void
	asyncAccept(Handler&& handler) {
		async_handshake(asio::ssl::stream_base::server, Solace::fwd<Handler>(handler));
	}

	/// Close the connection at once. The peer is not told: every 9P message has its size, so it notices a missing part.
	void close(asio::error_code& ec) {
		auto const guard = NoSigPipe{};  // The kernel sends what it has encrypted already, and the peer may be gone
		next_layer().close(ec);
	}

	/// Whether an error only means that the client closed the connection without the goodbye of TLS, as the kernel does.
	static bool isEndOfStream(asio::error_code const& ec) noexcept { return ec == asio::ssl::error::stream_truncated; }

	/// Look up the user of the client's certificate, once the handshake is complete.
	void identifyPeer();

	/// Name of the account that the client's certificate was issued to. Empty before the handshake.
	std::string const& user() const noexcept { return _user; }

	/// Whether the client would still be the same user with other settings. False before the handshake.
	bool isAcceptedBy(TlsContext const& context) const { return !_user.empty() && userIn(context) == _user; }

private:
	std::string userIn(TlsContext const& context) const;

	std::shared_ptr<TlsContext>	_tls;  //!< OpenSSL calls it during the handshake
	std::string					_user;
};


}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLS_HPP
