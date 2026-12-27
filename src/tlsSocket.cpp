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
#include "tlsSocket.hpp"

#include "asio_utils.hpp"

#include <solace/posixErrorDomain.hpp>

#include <algorithm>


using namespace Solace;
using namespace apsio::impl;


namespace {

bool
isBusy(asio::error_code const& ec) noexcept {
	return ec == asio::error::would_block || ec == asio::error::try_again;
}

}  // anonymous namespace


Next
TlsSocket::handshake(asio::error_code& ec) noexcept {
	if (!next_layer().non_blocking() && next_layer().non_blocking(true, ec)) {
		return Next::Done;
	}

	while (true) {
		while (_handshake && !_handshake->unsent().empty()) {
			auto const sent = next_layer().send(asio_buffer(_handshake->unsent()), 0, ec);
			if (isBusy(ec)) {
				ec = {};
				return Next::Writable;
			}
			if (ec) {
				return Next::Done;
			}
			_handshake->onSent(sent);
		}

		if (_state == TlsHandshake::State::Failed) {
			ec = {static_cast<int>(_handshake->error()), asio::error::get_ssl_category()};
			_handshake.reset();
			return Next::Done;
		}
		if (_state == TlsHandshake::State::Done) {
			ec = establish();
			_handshake.reset();
			return Next::Done;
		}

		auto dest = workspace().memory.view().slice(0, TlsRecord::MaxSize);
		auto const size = next_layer().receive(asio_buffer(dest), 0, ec);
		if (isBusy(ec)) {
			ec = {};
			return Next::Readable;
		}
		if (ec) {
			ec = (ec == asio::error::eof) ? asio::error_code{asio::ssl::error::stream_truncated} : ec;
			return Next::Done;
		}

		if (!_handshake) {  // Not before the client has sent anything: it takes much memory
			auto maybeHandshake = TlsHandshake::make(_context->sslContext().native_handle(), peerName());
			if (!maybeHandshake) {
				ec = asio::error::no_memory;
				return Next::Done;
			}
			_handshake = maybeHandshake.moveResult();
		}
		_state = _handshake->advance(dest.slice(0, size));
	}
}


asio::error_code
TlsSocket::establish() noexcept {
	auto maybeEstablished = _handshake->finish();
	if (!maybeEstablished) {
		return refuse(maybeEstablished.getError());
	}
	auto established = maybeEstablished.moveResult();
	if (established.identity.user.empty()) {  // Nobody has verified the certificate. This can not happen
		return refuse(makeError(GenericError::ACCES, "TLS user"));
	}

	auto left = workspace().memory.view().slice(0, std::min<size_t>(_handshake->leftSize(), TlsRecord::MaxSize));
	_handshake->takeLeft(left);
	if (auto const ec = begin(mv(established.received), mv(established.sent), left)) {
		return ec;
	}

	_identity = mv(established.identity);
	_usesKernel = _context->usesKernel();
	_context.reset();
	return {};
}


void
TlsSocket::identifyPeer() noexcept {
	if (_usesKernel) {
		useKernel();
	}

	auto const peer = peerName();
	log().of(peer.view()).info("TLS: connection of '{}': the {} encrypts, and the library decrypts", user(),
							   sendsInKernel() ? "kernel" : "library");
}
