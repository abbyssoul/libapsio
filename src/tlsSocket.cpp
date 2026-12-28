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


using namespace Solace;
using namespace apsio::impl;


Next
TlsSocket::handshake(asio::error_code& ec) noexcept {
	if (!next_layer().non_blocking() && next_layer().non_blocking(true, ec)) {
		return Next::Done;
	}

	auto const next = _acceptance->advance(next_layer().native_handle(), workspace().memory.view(), ec);
	if (next == Next::Done) {
		if (!ec) {
			ec = establish();
		}
		_acceptance.reset();
	}
	return next;
}


asio::error_code
TlsSocket::establish() noexcept {
	auto left = workspace().memory.view();
	auto maybeEstablished = _acceptance->finish(left);
	if (!maybeEstablished) {
		return refuse(maybeEstablished.getError());
	}
	auto established = maybeEstablished.moveResult();
	if (auto const ec = begin(mv(established.received), mv(established.sent), left)) {
		return ec;
	}

	_identity = mv(established.identity);
	_usesKernel = _acceptance->usesKernel();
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
