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
 *	@file		src/tlsAcceptance.cpp
 ******************************************************************************/
#include "tlsAcceptance.hpp"

#include <solace/posixErrorDomain.hpp>

#include <asio/ssl/error.hpp>

#include <algorithm>


using namespace Solace;
using namespace apsio::impl;


Next
TlsAcceptance::advance(NativeSocket socket, MutableMemoryView scratch, asio::error_code& ec) noexcept {
	while (true) {
		while (_handshake && !_handshake->unsent().empty()) {
			auto const sent = sendSome(socket, _handshake->unsent(), ec);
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
			return Next::Done;
		}
		if (_state == TlsHandshake::State::Done) {
			return Next::Done;
		}

		auto dest = scratch.slice(0, TlsRecord::MaxSize);
		auto const size = receiveSome(socket, dest, ec);
		if (isBusy(ec)) {
			ec = {};
			return Next::Readable;
		}
		if (ec) {
			ec = (ec == asio::error::eof) ? asio::error_code{asio::ssl::error::stream_truncated} : ec;
			return Next::Done;
		}

		if (!_handshake) {  // Not before the client has sent anything: it takes much memory
			if (hasPeerLeft(socket)) {  // It did not want to wait for its turn. That is common if many connect at once
				ec = asio::ssl::error::stream_truncated;
				return Next::Done;
			}
			auto maybeHandshake = TlsHandshake::make(_context->sslContext().native_handle(), PeerName{socket});
			if (!maybeHandshake) {
				ec = asio::error::no_memory;
				return Next::Done;
			}
			_handshake = maybeHandshake.moveResult();
		}
		_state = _handshake->advance(dest.slice(0, size));
	}
}


apsio::Result<TlsEstablished>
TlsAcceptance::finish(MutableMemoryView& left) noexcept {
	auto maybeEstablished = _handshake->finish();
	if (!maybeEstablished) {
		return maybeEstablished.moveError();
	}
	if ((*maybeEstablished).identity.user.empty()) {  // Nobody has verified the certificate. This can not happen
		return makeError(GenericError::ACCES, "TLS user");
	}

	left = left.slice(0, std::min<size_t>(_handshake->leftSize(), TlsRecord::MaxSize));
	_handshake->takeLeft(left);
	return maybeEstablished;
}
