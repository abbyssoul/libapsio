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
 * libapsio: mutual TLS: who the certificate of a client belongs to
 *	@file		apsio/impl/tls.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLS_HPP
#define APSIO_SRC_TLS_HPP

#include "log.hpp"
#include "socketPeer.hpp"  // PeerName
#include "tlsIdentity.hpp"

#include "apsio/server.hpp"

#include <asio/ssl.hpp>

#include <map>
#include <memory>
#include <string>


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
	 * Decide again on a client that another context has accepted, with the settings of this one. What does not depend on
	 * the client is only done once for each authority.
	 * @param identity Shares what is known of its authority with others afterwards, if it is accepted.
	 * @param client Its name in the log, which explains a refusal.
	 * @return Whether it is the same user still. False if that can not be decided.
	 */
	bool accepts(TlsIdentity& identity, PeerName const& client);

private:
	TlsContext(std::string domain, Log const& log);

	/// Called by OpenSSL during a handshake, instead of its own verification.
	static int verifyPeer(X509_STORE_CTX* verification, void* self);

	/**
	 * Decide on a certificate. The client must have proven to have its key.
	 * @param verification Set up for it by OpenSSL.
	 * @return Without a user if it is not accepted.
	 */
	TlsIdentity verify(X509* certificate, X509_STORE_CTX* verification, Log const& log);

	/// Find the authority with this digest, or add it.
	std::shared_ptr<TlsAuthority>& authority(TlsDigest const& digest) { return _authorities[digest]; }

	asio::ssl::context					_context;
	std::string							_domain;  //!< Of the email addresses of users
	std::map<TlsDigest, std::string>	_pinnedKeys;  //!< SHA-256 of a public key -> user
	/// Those that have issued certificates of clients. Used by the thread of the server
	std::map<TlsDigest, std::shared_ptr<TlsAuthority>>	_authorities;
	bool								_hasAuthorities{false};
	bool								_usesKernel{false};
	Log									_log;
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLS_HPP
