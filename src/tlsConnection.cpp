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
#include "tlsConnection.hpp"

#include <solace/posixErrorDomain.hpp>

#include <algorithm>
#include <cstring>  // std::memcpy
#include <system_error>


using namespace Solace;
using namespace apsio::impl;


PeerName
TlsConnection::peerName() const noexcept {
	return PeerName{const_cast<next_layer_type&>(_socket).native_handle()};
}


asio::error_code
TlsConnection::refuse(Error const& reason) const noexcept {
	auto const peer = peerName();
	_log.of(peer.view()).warning("TLS: connection refused: {}", reason);
	return std::make_error_code(std::errc::protocol_error);
}


asio::error_code
TlsConnection::begin(TlsTrafficKeys&& received, TlsTrafficKeys&& sent, MemoryView arrived) noexcept {
	asio::error_code ec;
	if (_socket.non_blocking(true, ec)) {
		return ec;
	}
	if (!keep({}, arrived)) {
		return asio::error::no_memory;
	}

	_link.emplace(mv(received), mv(sent));
	return {};
}


void
TlsConnection::describe(TlsSecrets& dest) const noexcept {
	_link->describe(dest);
	dest.arrivedSize = static_cast<uint32>(arrived().size());
}


MemoryView
TlsConnection::arrived() const noexcept {
	return _received.memory.view().slice(_received.textEnd, _received.end);
}


size_t
TlsConnection::takeText(MutableMemoryView dest) noexcept {
	auto const size = std::min<size_t>(_received.textEnd - _received.begin, dest.size());
	if (size > 0) {
		std::memcpy(dest.dataAddress(), _received.memory.view().slice(_received.begin, _received.end).dataAddress(), size);
		_received.begin += static_cast<uint32>(size);
		if (_received.empty()) {
			_received = {};
		}
	}
	return size;
}


bool
TlsConnection::keep(MemoryView text, MemoryView records) noexcept {
	auto const size = text.size() + records.size();
	if (size == 0) {
		return true;
	}

	auto const buffers = _workspace->buffers.lock();
	auto maybeMemory = buffers ? buffers->allocate(size) : makeError(GenericError::NOMEM, "TLS record");
	if (!maybeMemory) {
		return false;
	}
	_received.memory = maybeMemory.moveResult();
	auto dest = _received.memory.view();
	if (!text.empty()) {
		std::memcpy(dest.dataAddress(), text.dataAddress(), text.size());
	}
	if (!records.empty()) {
		std::memcpy(dest.slice(text.size(), size).dataAddress(), records.dataAddress(), records.size());
	}
	_received.begin = 0;
	_received.textEnd = static_cast<uint32>(text.size());
	_received.end = static_cast<uint32>(size);
	return true;
}


Next
TlsConnection::read(asio::mutable_buffer buffer, size_t& size, asio::error_code& ec) noexcept {
	auto dest = wrapMemory(static_cast<byte*>(buffer.data()), buffer.size());
	size = takeText(dest);
	if (size == dest.size()) {
		return Next::Done;
	}

	// Decrypt what is there already, and then what arrives, straight to where it belongs
	auto scratch = _workspace->memory.view();
	auto arrived = scratch.slice(0, _received.end - _received.begin);
	if (!arrived.empty()) {
		auto const kept = _received.memory.view().slice(_received.begin, _received.end);
		std::memcpy(arrived.dataAddress(), kept.dataAddress(), kept.size());
		_received = {};
	}

	auto rest = MemoryView{};
	auto hasReceived = false;
	while (!_end) {
		auto isEnd = false;
		auto const maybeWritten = _link->open(_workspace->ciphers, arrived, dest.slice(size, dest.size()), rest, isEnd);
		if (!maybeWritten) {
			_end = refuse(maybeWritten.getError());
			break;
		}
		size += *maybeWritten;
		if (isEnd) {
			_end = asio::error::eof;
		}
		if (_end || size == dest.size() || (hasReceived && size > 0)) {
			break;
		}

		// What is left is less than a record. No more is received than fits, or it would have to be kept
		if (!arrived.empty()) {
			std::memmove(scratch.dataAddress(), arrived.dataAddress(), arrived.size());
		}
		auto const room = dest.size() - size;
		auto const limit = std::max<size_t>(
				TlsRecord::MaxSize, room + (room / TlsRecord::MaxTextSize + 2) * TlsRecord::Overhead);
		asio::error_code failure;
		auto const added =
			receiveSome(_socket.native_handle(), scratch.slice(arrived.size(), std::min<size_t>(limit, scratch.size())),
						failure);
		arrived = scratch.slice(0, arrived.size() + added);
		if (isBusy(failure)) {
			break;
		}
		if (failure) {
			_end = (failure == asio::error::eof) ? asio::error_code{asio::ssl::error::stream_truncated} : failure;
		}
		hasReceived = true;
	}

	if (!_end && !keep(rest, arrived)) {
		_end = asio::error::no_memory;
	}
	if (size > 0) {  // If this was the end, the next call tells
		return Next::Done;
	}
	ec = _end;
	return ec ? Next::Done : Next::Readable;
}


Next
TlsConnection::write(asio::const_buffer buffer, size_t& size, asio::error_code& ec) noexcept {
	if (buffer.size() == 0) {
		return Next::Done;
	}

	auto const text = wrapMemory(static_cast<byte const*>(buffer.data()), buffer.size());
	if (sendsInKernel()) {
		ec = _link->renewKernelKeys(_socket.native_handle());
		size = ec ? 0 : sendSome(_socket.native_handle(), text, ec);
		if (isBusy(ec)) {
			ec = {};
			return Next::Writable;
		}
		return Next::Done;
	}

	auto sealed = _unsentPart;
	if (sealed.empty()) {
		_unsentText = std::min<size_t>(text.size(), TlsRecord::MaxTextSize);
		auto const maybeSealed =
			_link->seal(_workspace->ciphers, text.slice(0, _unsentText), _workspace->sealed.view());
		if (!maybeSealed) {
			ec = refuse(maybeSealed.getError());
			return Next::Done;
		}
		sealed = *maybeSealed;
	}

	auto const sent = sendSome(_socket.native_handle(), sealed, ec);
	if (ec && !isBusy(ec)) {
		return Next::Done;
	}
	ec = {};
	auto const left = sealed.slice(sent, sealed.size());
	if (left.empty()) {
		_unsent = {};
		_unsentPart = {};
		size = _unsentText;
		return Next::Done;
	}

	// The number of the record is used up: it has to be sent as it is
	if (_unsent.empty()) {
		auto const buffers = _workspace->buffers.lock();
		auto maybeMemory = buffers ? buffers->allocate(left.size()) : makeError(GenericError::NOMEM, "TLS record");
		if (!maybeMemory) {
			ec = asio::error::no_memory;
			return Next::Done;
		}
		_unsent = maybeMemory.moveResult();
		std::memcpy(_unsent.view().dataAddress(), left.dataAddress(), left.size());
		_unsentPart = _unsent.view().slice(0, left.size());
	} else {
		_unsentPart = left;
	}
	return Next::Writable;
}
