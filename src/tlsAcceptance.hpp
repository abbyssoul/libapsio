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
 * libapsio: the handshake of a TLS connection, over its socket
 *	@file		src/tlsAcceptance.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSACCEPTANCE_HPP
#define APSIO_SRC_TLSACCEPTANCE_HPP

#include "handshakeGate.hpp"
#include "next.hpp"
#include "socket.hpp"
#include "tls.hpp"
#include "tlsHandshake.hpp"

#include <memory>


namespace apsio::impl {

/// Proves who this server is, and verifies the client. OpenSSL does that. It is gone when this is destroyed.
class TlsAcceptance {
public:
	explicit TlsAcceptance(std::shared_ptr<TlsContext> context) noexcept
		: _context{Solace::mv(context)}
	{}

	/// Needed before advance is called. @see HandshakeGate::ask
	HandshakePlace& place() noexcept { return _place; }
	HandshakePlace const& place() const noexcept { return _place; }

	/**
	 * Do what is possible without waiting.
	 * @param scratch Room for what arrives, at least TlsRecord::MaxSize bytes.
	 * @return What it needs to go on. If it is done without an error, @see finish.
	 */
	Next advance(NativeSocket socket, Solace::MutableMemoryView scratch, asio::error_code& ec) noexcept;

	/**
	 * What to go on with, once it is done.
	 * @param left Set to the bytes that came after the handshake, which are put there: at least TlsRecord::MaxSize.
	 * @return An error if the connection has to be closed.
	 */
	[[nodiscard]]
	Result<TlsEstablished> finish(Solace::MutableMemoryView& left) noexcept;

	/// Whether the kernel is to encrypt, if it can.
	bool usesKernel() const noexcept { return _context->usesKernel(); }

private:
	HandshakePlace					_place{};  //!< Left after OpenSSL is gone
	std::shared_ptr<TlsContext>		_context;
	std::unique_ptr<TlsHandshake>	_handshake{};
	TlsHandshake::State				_state{TlsHandshake::State::Going};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_TLSACCEPTANCE_HPP
