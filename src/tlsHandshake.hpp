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
 * libapsio: handshake of TLS 1.3 in memory. No I/O here.
 *	@file		src/tlsHandshake.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSHANDSHAKE_HPP
#define APSIO_SRC_TLSHANDSHAKE_HPP

#include "socketPeer.hpp"  // PeerName
#include "tlsRecords.hpp"

#include "apsio/types.hpp"

#include <solace/memoryView.hpp>
#include <solace/mutableMemoryView.hpp>
#include <solace/types.hpp>

#include <openssl/ssl.h>

#include <memory>
#include <string>


namespace apsio {
namespace impl {

/// What is left of a handshake. OpenSSL is not needed any more.
struct TlsEstablished {
	TlsTrafficKeys	received;  //!< For what the client sends
	TlsTrafficKeys	sent;	   //!< For what we send
	std::string		user;	   //!< Whom the certificate belongs to
	std::string		certificates;  //!< That of the client, then the others it has sent, all in DER
};


/**
 * The server's part of a handshake. OpenSSL does it, but only reads from and writes to memory. It gives us the secrets,
 * so that everything after it is up to TlsRecordReader and TlsRecordWriter. Then this can be destroyed: OpenSSL takes
 * about 70 KiB for a handshake, and kept half of that for as long as there was a connection.
 *
 * It has to stay where it is, as OpenSSL has its address.
 */
struct TlsHandshake {
	enum class State {
		Going,  //!< It needs more from the client
		Done,
		Failed  //!< What is unsent may tell the client why
	};

	/// @param client Its name in the log.
	/// @return An error if there is no memory.
	[[nodiscard]]
	static Result<std::unique_ptr<TlsHandshake>> make(SSL_CTX* context, PeerName const& client) noexcept;

	TlsHandshake(TlsHandshake const&) = delete;
	TlsHandshake& operator= (TlsHandshake const&) = delete;
	~TlsHandshake();

	/// The handshake that a connection of OpenSSL belongs to, or nullptr.
	static TlsHandshake* of(SSL const* ssl) noexcept;

	/// For SSL_CTX_set_keylog_callback: the one public way to get the secrets. Nothing is ever written anywhere.
	static void onSecret(SSL const* ssl, char const* line) noexcept;

	PeerName const& client() const noexcept { return _client; }

	/// Set by whoever verifies the certificate.
	void user(std::string&& name) noexcept { _user = Solace::mv(name); }

	/// Go on with bytes of the client. Those that follow the handshake are kept, @see leftSize
	State advance(Solace::MemoryView arrived) noexcept;

	/// Error of OpenSSL, if it has failed.
	unsigned long error() const noexcept { return _error; }  // NOLINT(runtime/int): as OpenSSL has it

	/// What has to be sent to the client, whatever the state is.
	Solace::MemoryView unsent() const noexcept;

	/// So many bytes of it were sent.
	void onSent(size_t size) noexcept;

	/// Number of bytes that came after the handshake.
	size_t leftSize() const noexcept;

	/// Take these. @param dest Has to have room for all.
	void takeLeft(Solace::MutableMemoryView dest) noexcept;

	/**
	 * What to go on with, once it is done.
	 * @return An error if OpenSSL has kept something from us. Then the connection has to be closed.
	 */
	[[nodiscard]]
	Result<TlsEstablished> finish() noexcept;

private:
	struct Deleter {
		void operator() (SSL* ssl) const noexcept { SSL_free(ssl); }
	};

	/// The secret of one direction.
	struct Secret {
		Solace::byte	bytes[TlsTrafficKeys::MaxSecretSize]{};
		size_t			size{0};
	};

	TlsHandshake() noexcept = default;

	std::unique_ptr<SSL, Deleter>	_ssl;
	BIO*							_arrived{nullptr};  //!< Belongs to _ssl, as the next one
	BIO*							_unsent{nullptr};
	PeerName						_client;
	Secret							_clientSecret;
	Secret							_serverSecret;
	std::string						_user;
	unsigned long					_error{0};  // NOLINT(runtime/int)
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSHANDSHAKE_HPP
