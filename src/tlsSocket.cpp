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

#include <solace/posixErrorDomain.hpp>

#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>  // std::memcpy
#include <new>  // std::nothrow
#include <system_error>

#if defined(__linux__)
#include <linux/tls.h>
#include <netinet/in.h>  // IPPROTO_TCP
#include <sys/socket.h>

#include <cerrno>
#endif


using namespace Solace;
using namespace apsio::impl;


namespace {

bool
isBusy(asio::error_code const& ec) noexcept {
	return ec == asio::error::would_block || ec == asio::error::try_again;
}

/// Receive what there is, up to a size, without waiting.
size_t
receiveSome(asio::ip::tcp::socket& socket, MutableMemoryView dest, asio::error_code& ec) noexcept {
	return socket.receive(asio::buffer(dest.dataAddress(), dest.size()), 0, ec);
}

/// Send what the socket takes without waiting.
size_t
sendSome(asio::ip::tcp::socket& socket, MemoryView data, asio::error_code& ec) noexcept {
	return socket.send(asio::buffer(data.dataAddress(), data.size()), 0, ec);
}


#if defined(__linux__)

constexpr int TlsLevel = 282;  // SOL_TLS, which not every C library has

template <typename Info>
int
setCipher(int socket, Info& info, TlsTrafficKeys const& keys) noexcept {
	auto const iv = keys.iv();
	info.info.version = TLS_1_3_VERSION;
	// The kernel has the IV in two parts, except for ChaCha20, where the first one is empty
	constexpr auto SaltSize = TlsTrafficKeys::NonceSize - sizeof(info.iv);
	if constexpr (SaltSize > 0) {
		static_assert(sizeof(info.salt) == SaltSize);
		std::memcpy(info.salt, iv.begin(), SaltSize);
	}
	std::memcpy(info.iv, iv.begin() + SaltSize, sizeof(info.iv));
	std::memcpy(info.key, keys.key().begin(), sizeof(info.key));
	for (size_t i = 0; i < sizeof(info.rec_seq); ++i) {
		info.rec_seq[i] = static_cast<unsigned char>(keys.number() >> (8 * (sizeof(info.rec_seq) - 1 - i)));
	}

	auto const result = setsockopt(socket, TlsLevel, TLS_TX, &info, sizeof(info));
	auto const error = errno;
	OPENSSL_cleanse(&info, sizeof(info));
	return result == 0 ? 0 : error;
}

/// Have the kernel encrypt with these keys from now on. @return 0 or an error of the system.
int
giveToKernel(int socket, TlsTrafficKeys const& keys) noexcept {
	switch (keys.cipher()) {
	case TlsCipher::Aes128Gcm: {
		tls12_crypto_info_aes_gcm_128 info{};
		info.info.cipher_type = TLS_CIPHER_AES_GCM_128;
		return setCipher(socket, info, keys);
	}
	case TlsCipher::Aes256Gcm: {
		tls12_crypto_info_aes_gcm_256 info{};
		info.info.cipher_type = TLS_CIPHER_AES_GCM_256;
		return setCipher(socket, info, keys);
	}
	case TlsCipher::ChaCha20Poly1305: {
#if defined(TLS_CIPHER_CHACHA20_POLY1305)
		tls12_crypto_info_chacha20_poly1305 info{};
		info.info.cipher_type = TLS_CIPHER_CHACHA20_POLY1305;
		return setCipher(socket, info, keys);
#else
		return EOPNOTSUPP;
#endif
	}
	}
	return EOPNOTSUPP;
}

/// Send the message of the handshake that new keys follow. The kernel encrypts it.
int
sendKeyUpdate(int socket) noexcept {
	byte message[] = {24, 0, 0, 1, 0};  // Our keys change, but the client may keep its own
	auto part = iovec{message, sizeof(message)};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(unsigned char))]{};
	auto header = msghdr{};
	header.msg_iov = &part;
	header.msg_iovlen = 1;
	header.msg_control = control;
	header.msg_controllen = sizeof(control);

	auto* const type = CMSG_FIRSTHDR(&header);
	type->cmsg_level = TlsLevel;
	type->cmsg_type = TLS_SET_RECORD_TYPE;
	type->cmsg_len = CMSG_LEN(sizeof(unsigned char));
	*CMSG_DATA(type) = static_cast<unsigned char>(TlsContent::Handshake);

	while (true) {
		auto const sent = sendmsg(socket, &header, MSG_DONTWAIT | MSG_NOSIGNAL);
		if (sent == static_cast<ssize_t>(sizeof(message))) {
			return 0;
		}
		if (sent >= 0) {  // The kernel takes a record this small whole, or not at all
			return EPROTO;
		}
		if (errno != EINTR) {
			return errno;
		}
	}
}

#endif  // __linux__

}  // anonymous namespace


apsio::Result<std::shared_ptr<TlsWorkspace>>
TlsWorkspace::make(BufferPool& buffers) noexcept {
	auto maybeCiphers = TlsCiphers::make();
	if (!maybeCiphers) {
		return maybeCiphers.moveError();
	}
	auto maybeMemory = buffers.allocate(Size);
	if (!maybeMemory) {
		return maybeMemory.moveError();
	}

	std::shared_ptr<TlsWorkspace> workspace;
	if (runsOutOfMemory([&]() {
			workspace = std::make_shared<TlsWorkspace>(maybeCiphers.moveResult(), maybeMemory.moveResult(),
													   buffers.weak_from_this());
		})) {
		return makeError(GenericError::NOMEM, "TLS workspace");
	}
	return apsio::Result<std::shared_ptr<TlsWorkspace>>{types::okTag, mv(workspace)};
}


PeerName
TlsSocket::peerName() const noexcept {
	return PeerName{const_cast<next_layer_type&>(_socket).native_handle()};
}


asio::error_code
TlsSocket::refuse(Error const& reason) const noexcept {
	auto const peer = peerName();
	_log.of(peer.view()).warning("TLS: connection refused: {}", reason);
	return std::make_error_code(std::errc::protocol_error);
}


Next
TlsSocket::handshake(asio::error_code& ec) noexcept {
	if (!_socket.non_blocking() && _socket.non_blocking(true, ec)) {
		return Next::Done;
	}

	while (true) {
		while (_handshake && !_handshake->unsent().empty()) {
			auto const sent = sendSome(_socket, _handshake->unsent(), ec);
			if (isBusy(ec)) {
				ec = {};
				return Next::Writable;
			}
			if (ec) {
				return Next::Done;
			}
			_handshake->onSent(sent);
		}

		if (_handshakeState == TlsHandshake::State::Failed) {
			ec = {static_cast<int>(_handshake->error()), asio::error::get_ssl_category()};
			_handshake.reset();
			return Next::Done;
		}
		if (_handshakeState == TlsHandshake::State::Done) {
			ec = establish();
			_handshake.reset();
			return Next::Done;
		}

		auto const dest = _workspace->memory.view().slice(0, TlsRecord::MaxSize);
		auto const size = receiveSome(_socket, dest, ec);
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
		_handshakeState = _handshake->advance(dest.slice(0, size));
	}
}


asio::error_code
TlsSocket::establish() noexcept {
	auto maybeEstablished = _handshake->finish();
	if (!maybeEstablished) {
		return refuse(maybeEstablished.getError());
	}

	auto established = maybeEstablished.moveResult();
	if (established.user.empty()) {  // The certificate was not verified by us. This can not happen
		return refuse(makeError(GenericError::ACCES, "TLS user"));
	}

	if (auto const left = _handshake->leftSize(); left > 0) {
		auto const records = _workspace->memory.view().slice(0, left);
		_handshake->takeLeft(records);
		if (!keep({}, records)) {
			return asio::error::no_memory;
		}
	}

	_user = mv(established.user);
	_certificates = mv(established.certificates);
	_reader.emplace(mv(established.received));
	if (_context->usesKernel()) {
		useKernel(mv(established.sent));
	} else {
		_writer.emplace(mv(established.sent));
	}
	_context.reset();
	return {};
}


void
TlsSocket::useKernel(TlsTrafficKeys&& keys) noexcept {
#if defined(__linux__)
	constexpr int UlpOption = 31;  // TCP_ULP, which not every C library has
	auto const socket = _socket.native_handle();
	if (setsockopt(socket, IPPROTO_TCP, UlpOption, "tls", sizeof("tls")) == 0 && giveToKernel(socket, keys) == 0) {
		_kernelKeys.emplace(mv(keys));
		return;
	}
#endif
	_writer.emplace(mv(keys));
}


void
TlsSocket::identifyPeer() noexcept {
	auto const peer = peerName();
	_log.of(peer.view()).info("TLS: connection of '{}': the {} encrypts, and the library decrypts", _user,
							  sendsInKernel() ? "kernel" : "library");
}


bool
TlsSocket::isAcceptedBy(TlsContext const& context) const {
	auto const peer = peerName();
	return !_user.empty() && context.userOf(_certificates, context.log().of(peer.view())) == _user;
}


size_t
TlsSocket::takeText(MutableMemoryView dest) noexcept {
	auto const size = std::min<size_t>(_received.textEnd - _received.begin, dest.size());
	if (size > 0) {
		std::memcpy(dest.dataAddress(), _received.memory.get() + _received.begin, size);
		_received.begin += static_cast<uint32>(size);
		if (_received.empty()) {
			_received = {};
		}
	}
	return size;
}


bool
TlsSocket::keep(MemoryView text, MemoryView records) noexcept {
	auto const size = text.size() + records.size();
	if (size == 0) {
		return true;
	}

	_received.memory.reset(new (std::nothrow) byte[size]);
	if (!_received.memory) {
		return false;
	}
	if (!text.empty()) {
		std::memcpy(_received.memory.get(), text.dataAddress(), text.size());
	}
	if (!records.empty()) {
		std::memcpy(_received.memory.get() + text.size(), records.dataAddress(), records.size());
	}
	_received.begin = 0;
	_received.textEnd = static_cast<uint32>(text.size());
	_received.end = static_cast<uint32>(size);
	return true;
}


apsio::Result<size_t>
TlsSocket::openRecords(MutableMemoryView& arrived, MutableMemoryView dest, MemoryView& rest) noexcept {
	size_t written = 0;
	while (!_end && written < dest.size() && !arrived.empty()) {
		auto maybeOpened = _reader->open(_workspace->ciphers, arrived, dest.slice(written, dest.size()));
		if (!maybeOpened) {
			return maybeOpened.moveError();
		}
		if (!*maybeOpened) {
			break;
		}

		auto const& opened = **maybeOpened;
		written += opened.written;
		rest = opened.rest;
		arrived = arrived.slice(opened.size, arrived.size());
		if (opened.kind == TlsOpened::Kind::KeysWanted) {
			_owesNewKeys.isSet.store(true);  // The answer goes before the next data
		}
		if (opened.kind == TlsOpened::Kind::End) {
			_end = asio::error::eof;
		}
	}
	return apsio::Result<size_t>{types::okTag, written};
}


Next
TlsSocket::read(asio::mutable_buffer buffer, size_t& size, asio::error_code& ec) noexcept {
	auto dest = wrapMemory(static_cast<byte*>(buffer.data()), buffer.size());
	size = takeText(dest);
	if (size == dest.size()) {
		return Next::Done;
	}

	// Decrypt what is there already, and then what arrives, straight to where it belongs
	auto scratch = _workspace->memory.view();
	auto arrived = scratch.slice(0, _received.end - _received.begin);
	if (!arrived.empty()) {
		std::memcpy(arrived.dataAddress(), _received.memory.get() + _received.begin, arrived.size());
		_received = {};
	}

	auto rest = MemoryView{};
	auto hasReceived = false;
	while (!_end) {
		auto const maybeWritten = openRecords(arrived, dest.slice(size, dest.size()), rest);
		if (!maybeWritten) {
			_end = refuse(maybeWritten.getError());
			break;
		}
		size += *maybeWritten;
		if (_end || size == dest.size() || (hasReceived && size > 0)) {
			break;
		}

		// What is left is less than a record. No more is received than fits, or it would have to be kept
		if (!arrived.empty()) {
			std::memmove(scratch.dataAddress(), arrived.dataAddress(), arrived.size());
		}
		auto const room = dest.size() - size;
		auto const limit = std::max(TlsRecord::MaxSize, room + (room / TlsRecord::MaxTextSize + 2) * TlsRecord::Overhead);
		asio::error_code failure;
		auto const added =
			receiveSome(_socket, scratch.slice(arrived.size(), std::min<size_t>(limit, scratch.size())), failure);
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


asio::error_code
TlsSocket::renewKernelKeys([[maybe_unused]] int socket) noexcept {
	if (!_owesNewKeys.isSet.exchange(false)) {
		return {};
	}

#if defined(__linux__)
	if (auto const error = sendKeyUpdate(socket); error != 0) {
		_owesNewKeys.isSet.store(true);  // If the socket was full, this is tried again
		return {error, asio::error::get_system_category()};
	}

	if (!_kernelKeys->update()) {
		return std::make_error_code(std::errc::protocol_error);
	}
	// Before Linux 6.14, keys can not be replaced. The connection has to end then, as the client expects new ones
	return {giveToKernel(socket, *_kernelKeys), asio::error::get_system_category()};
#else
	return asio::error::operation_not_supported;
#endif
}


asio::error_code
TlsSocket::sendFromThread(PipedMessage& message, int socket) noexcept {
	auto const ec = renewKernelKeys(socket);
	return ec ? ec : message.sendTo(socket);
}


Next
TlsSocket::write(asio::const_buffer buffer, size_t& size, asio::error_code& ec) noexcept {
	if (buffer.size() == 0) {
		return Next::Done;
	}

	auto const text = wrapMemory(static_cast<byte const*>(buffer.data()), buffer.size());
	if (sendsInKernel()) {
		ec = renewKernelKeys(static_cast<int>(_socket.native_handle()));
		size = ec ? 0 : sendSome(_socket, text, ec);
		if (isBusy(ec)) {
			ec = {};
			return Next::Writable;
		}
		return Next::Done;
	}

	auto sealed = _unsentPart;
	if (sealed.empty()) {
		auto scratch = _workspace->memory.view();
		size_t begin = 0;
		if (_owesNewKeys.isSet.exchange(false)) {
			auto const maybeUpdate = _writer->sealKeyUpdate(_workspace->ciphers, scratch);
			if (!maybeUpdate) {
				ec = refuse(maybeUpdate.getError());
				return Next::Done;
			}
			begin = (*maybeUpdate).size();
		}

		_unsentText = std::min<size_t>(text.size(), TlsRecord::MaxTextSize);
		auto const maybeRecord = _writer->seal(_workspace->ciphers, TlsContent::Data, text.slice(0, _unsentText),
											   scratch.slice(begin, scratch.size()));
		if (!maybeRecord) {
			ec = refuse(maybeRecord.getError());
			return Next::Done;
		}
		sealed = scratch.slice(0, begin + (*maybeRecord).size());
	}

	auto const sent = sendSome(_socket, sealed, ec);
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
