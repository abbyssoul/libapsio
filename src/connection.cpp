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
 *	@file		src/connection.cpp
 ******************************************************************************/
#include "connection.hpp"

#include "handOver.hpp"

#include <solace/error.hpp>

#if defined(APSIO_WITH_TLS)
#include <asio/ssl/error.hpp>
#endif

#include <algorithm>
#include <cstring>  // std::memcpy
#include <system_error>


using namespace Solace;
using namespace apsio::impl;


bool
Connection::isUsualEnd(asio::error_code const& ec) noexcept {
#if defined(APSIO_WITH_TLS)
	if (ec == asio::ssl::error::stream_truncated) {  // Without the goodbye of TLS. The kernel does not say it either
		return true;
	}
#endif
	return ec == asio::error::eof || ec == asio::error::operation_aborted;
}


asio::error_code
Connection::refuse(Log const& log, Error const& reason) const noexcept {
	log.warning("TLS: connection refused: {}", reason);
	return std::make_error_code(std::errc::protocol_error);
}


std::string const&
Connection::user() const noexcept {
#if defined(APSIO_WITH_TLS)
	return _identity.user;
#else
	static std::string const nobody{};
	return nobody;
#endif
}


#if !defined(APSIO_WITH_TLS)

Next
Connection::establish(Log const&, MutableMemoryView&, asio::error_code&) { return Next::Done; }


Received
Connection::open(MutableMemoryView, MutableMemoryView, Log const&) noexcept { return {}; }

#else

bool
Connection::isAcceptedBy(TlsContext& context) {
	return !_identity.user.empty() && context.accepts(_identity, PeerName{_socket.native()});
}


std::optional<std::chrono::seconds>
Connection::certificateTimeLeft() const noexcept {
	if (_identity.user.empty() || _identity.isListed) {
		return std::nullopt;
	}

	using std::chrono::seconds;
	auto const now = std::chrono::duration_cast<seconds>(std::chrono::system_clock::now().time_since_epoch());
	return seconds{_identity.validUntil} - now;
}


Next
Connection::establish(Log const& log, MutableMemoryView& records, asio::error_code& ec) {
	if (_isOfGateway) {
#if defined(__linux__)
		auto left = _workspace->memory.view();
		_isOfGateway = false;
		auto secrets = TlsSecrets{};
		auto connection = Socket{};
		ec = takeConnection(_socket.native(), connection, secrets, left);
		if (ec || !connection.isOpen()) {
			return Next::Done;
		}

		auto maybeLink = TlsLink::make(secrets);
		if (!maybeLink) {
			ec = refuse(log, maybeLink.getError());
			return Next::Done;
		}
		_link.emplace(maybeLink.moveResult());
		_wantsKernel = secrets.usesKernel != 0;
		ec = confirmHandOver(_socket.native());
		if (!ec) {
			log.info("The gateway has handed a connection over");
			_gateway = mv(_socket);
			_socket = mv(connection);
			_isRemote = true;
			records = left;
		}
#endif
		return Next::Done;
	}

	return shakeHands(log, records, ec);
}


Next
Connection::shakeHands(Log const& log, MutableMemoryView& records, asio::error_code& ec) {
	auto left = _workspace->memory.view();
	auto const next = _acceptance->advance(_socket.native(), left, ec);
	if (next != Next::Done || ec) {
		return next;
	}

	auto maybeEstablished = _acceptance->finish(left);
	if (!maybeEstablished) {
		ec = refuse(log, maybeEstablished.getError());
		return Next::Done;
	}

	auto established = maybeEstablished.moveResult();
	_link.emplace(mv(established.received), mv(established.sent));
	_identity = mv(established.identity);
	_wantsKernel = _acceptance->usesKernel();
	_acceptance->place().finish();
	_acceptance.reset();
	records = left;
	log.info("TLS: connection of '{}'", user());
	return Next::Done;
}


asio::error_code
Connection::sealAndSend(MemoryView text, size_t& sentSize, TlsSealer& sealer) noexcept {
	while (sentSize < text.size()) {
		auto const end = std::min<size_t>(sentSize + TlsWorkspace::MaxSealedText, text.size());
		auto const maybeSealed = _link->seal(sealer.ciphers, text.slice(sentSize, end), sealer.sealed.view());
		if (!maybeSealed) {
			return std::make_error_code(std::errc::protocol_error);
		}

		sentSize = end;  // It must not be encrypted again
		asio::error_code ec;
		auto const size = _socket.send(*maybeSealed, ec);
		if (ec && !isBusy(ec)) {
			return ec;
		}
		if (size < (*maybeSealed).size()) {
			sealer.left = (*maybeSealed).slice(size, (*maybeSealed).size());
			return asio::error::would_block;
		}
	}
	return {};
}


void
Connection::describe(TlsSecrets& dest) const noexcept {
	_link->describe(dest);
	dest.usesKernel = _wantsKernel ? 1 : 0;
}


Received
Connection::open(MutableMemoryView records, MutableMemoryView dest, Log const& log) noexcept {
	auto received = Received{.records = records};
	auto isEnd = false;
	auto const maybeSize = _link->open(_workspace->ciphers, received.records, dest, received.rest, isEnd);
	if (!maybeSize) {
		received.end = refuse(log, maybeSize.getError());
	} else {
		received.size = *maybeSize;
		if (isEnd) {
			received.end = asio::error::eof;
		}
	}
	return received;
}

#endif  // APSIO_WITH_TLS


bool
Connection::prepareForLarge([[maybe_unused]] Log const& log) noexcept {
#if defined(APSIO_WITH_TLS)
	if (_link && _wantsKernel && !_link->owesNewKeys()) {
		_wantsKernel = false;  // It is asked once
		_link->useKernel(_socket.native());
		if (_link->sendsInKernel()) {
			log.info("TLS: the kernel encrypts from now on");
		} else {
			log.info("TLS: the kernel can not encrypt, so the library goes on");
		}
	}
#endif
	return isDirect();
}


Received
Connection::receive([[maybe_unused]] MemoryView records,
					MutableMemoryView			dest,
					[[maybe_unused]] Log const& log) noexcept {
#if defined(APSIO_WITH_TLS)
	if (_link) {
		auto scratch = _workspace->memory.view();
		if (!records.empty()) {
			std::memcpy(scratch.dataAddress(), records.dataAddress(), records.size());
		}

		// All of a large message with its records, but little more, as that would have to be kept
		auto const limit = dest.size() + (dest.size() / TlsRecord::MaxTextSize + 2) * TlsRecord::Overhead;
		auto const end = std::min<size_t>(std::max<size_t>(TlsRecord::MaxSize, limit), scratch.size());
		asio::error_code ec;
		auto const size = _socket.receive(scratch.slice(records.size(), end), ec);
		auto received = open(scratch.slice(0, records.size() + size), dest, log);
		if (ec && !isBusy(ec) && !received.end) {
			received.end = (ec == asio::error::eof) ? asio::error_code{asio::ssl::error::stream_truncated} : ec;
		}
		return received;
	}
#endif

	auto received = Received{};
	received.size = _socket.receive(dest, received.end);
	if (isBusy(received.end)) {
		received.end = {};
	}
	return received;
}


Sent
Connection::send(MemoryView text, [[maybe_unused]] Log const& log) noexcept {
	auto sent = Sent{};
	auto data = text;
#if defined(APSIO_WITH_TLS)
	if (!isDirect()) {
		auto const maybeSealed = _link->seal(_workspace->ciphers, text, _workspace->sealed.view());
		if (!maybeSealed) {
			sent.error = refuse(log, maybeSealed.getError());
			return sent;
		}
		data = *maybeSealed;
	}
#endif

	auto const size = sendLeft(data, sent.error);
	if (!sent.error) {
		sent.size = text.size();
		sent.left = data.slice(size, data.size());
	}
	return sent;
}


size_t
Connection::sendLeft(MemoryView data, asio::error_code& ec) noexcept {
	ec = isDirect() ? prepareDirect() : asio::error_code{};
	auto const size = ec ? size_t{0} : _socket.send(data, ec);
	if (isBusy(ec)) {
		ec = {};
	}
	return size;
}


asio::error_code
Connection::sendMessage(PipedMessage& message) noexcept {
	auto const ec = prepareDirect();
	return ec ? ec : message.sendTo(static_cast<int>(_socket.native()));
}
