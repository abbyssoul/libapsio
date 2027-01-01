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
 *	@file		src/tlsLink.cpp
 ******************************************************************************/
#include "tlsLink.hpp"

#include "outOfMemory.hpp"

#include <solace/posixErrorDomain.hpp>

#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>  // std::memcpy
#include <new>  // std::nothrow
#include <system_error>

#if defined(__linux__)
#include <linux/tls.h>
#include <netinet/in.h>  // IPPROTO_TCP
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#endif


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace {

#if defined(__linux__)

constexpr int TlsLevel = 282;  // SOL_TLS, which not every C library has
constexpr int UlpOption = 31;  // TCP_ULP, the same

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

/// A socket that is closed at the end.
struct ProbeSocket {
	explicit ProbeSocket(int socket) noexcept
		: descriptor{socket} {}
	~ProbeSocket() {
		if (descriptor >= 0) {
			close(descriptor);
		}
	}

	ProbeSocket(ProbeSocket const&) = delete;
	ProbeSocket& operator= (ProbeSocket const&) = delete;

	int descriptor;
};

/// Connect with a listener of our own, at the loopback address. Keys can only be set for a socket that is connected.
template <typename Address>
int
connectToItself(int family, Address address, ProbeSocket const& listener, ProbeSocket const& client) noexcept {
	auto* const generic = reinterpret_cast<sockaddr*>(&address);
	auto		size	= static_cast<socklen_t>(sizeof(address));
	if (family < 0 || bind(listener.descriptor, generic, size) != 0 || listen(listener.descriptor, 1) != 0 ||
		getsockname(listener.descriptor, generic, &size) != 0) {
		return -1;
	}
	if (connect(client.descriptor, generic, size) != 0 && errno != EINPROGRESS) {
		return -1;
	}

	constexpr int MaxWait = 1000;  // Milliseconds. It is there at once, unless a firewall drops it
	auto waited = pollfd{listener.descriptor, POLLIN, 0};
	return poll(&waited, 1, MaxWait) == 1 ? accept4(listener.descriptor, nullptr, nullptr, SOCK_CLOEXEC) : -1;
}

int
connectToItself(int family, ProbeSocket const& listener, ProbeSocket const& client) noexcept {
	if (family == AF_INET) {
		auto address = sockaddr_in{};
		address.sin_family = AF_INET;
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		return connectToItself(family, address, listener, client);
	}

	auto address = sockaddr_in6{};
	address.sin6_family = AF_INET6;
	address.sin6_addr = in6addr_loopback;
	return connectToItself(family, address, listener, client);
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


KernelTls
apsio::impl::probeKernelTls() noexcept {
#if defined(__linux__)
	constexpr int Kind = SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC;
	for (auto const family : {AF_INET, AF_INET6}) {  // Either can be missing
		auto const listener = ProbeSocket{socket(family, Kind, 0)};
		auto const client	= ProbeSocket{socket(family, Kind, 0)};
		auto const server	= ProbeSocket{connectToItself(family, listener, client)};
		if (server.descriptor < 0) {
			continue;
		}
		if (setsockopt(server.descriptor, IPPROTO_TCP, UlpOption, "tls", sizeof("tls")) != 0) {
			return KernelTls::None;
		}

		byte secret[32]{};  // Nothing is ever sent with these
		auto maybeKeys = TlsTrafficKeys::make(TlsCipher::Aes128Gcm, wrapMemory(secret));
		if (!maybeKeys || giveToKernel(server.descriptor, *maybeKeys) != 0) {
			return KernelTls::None;
		}
		auto const isRenewed = (*maybeKeys).update() && giveToKernel(server.descriptor, *maybeKeys) == 0;
		return isRenewed ? KernelTls::Full : KernelTls::FixedKeys;
	}
#endif
	return KernelTls::None;
}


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
	auto maybeSealed = buffers.allocate(SealedSize);
	if (!maybeSealed) {
		return maybeSealed.moveError();
	}

	std::shared_ptr<TlsWorkspace> workspace;
	if (runsOutOfMemory([&]() {
			workspace = std::make_shared<TlsWorkspace>(maybeCiphers.moveResult(), maybeMemory.moveResult(),
													   maybeSealed.moveResult(), buffers.weak_from_this());
		})) {
		return makeError(GenericError::NOMEM, "TLS workspace");
	}
	return apsio::Result<std::shared_ptr<TlsWorkspace>>{types::okTag, mv(workspace)};
}


apsio::Result<std::unique_ptr<TlsSealer>>
TlsSealer::make(BufferPool& buffers) noexcept {
	auto maybeCiphers = TlsCiphers::make();
	if (!maybeCiphers) {
		return maybeCiphers.moveError();
	}
	auto maybeSealed = buffers.allocate(TlsWorkspace::SealedSize);
	if (!maybeSealed) {
		return maybeSealed.moveError();
	}

	std::unique_ptr<TlsSealer> sealer;
	if (runsOutOfMemory([&]() {
			sealer = std::make_unique<TlsSealer>(maybeCiphers.moveResult(), maybeSealed.moveResult());
		})) {
		return makeError(GenericError::NOMEM, "TLS sealer");
	}
	return apsio::Result<std::unique_ptr<TlsSealer>>{types::okTag, mv(sealer)};
}


TlsSecrets::~TlsSecrets() { OPENSSL_cleanse(this, sizeof(*this)); }


apsio::Result<TlsLink>
TlsLink::make(TlsSecrets const& secrets) noexcept {
	if (secrets.cipher > TlsCipher::ChaCha20Poly1305) {
		return makeError(GenericError::INVAL, "TLS secrets");
	}

	auto const keysOf = [&](TlsSecrets::Direction const& direction) {
		auto const secret = wrapMemory(direction.secret).slice(0, TlsTrafficKeys::secretSizeOf(secrets.cipher));
		return TlsTrafficKeys::make(secrets.cipher, secret, direction.number);
	};
	auto received = keysOf(secrets.received);
	if (!received) {
		return received.moveError();
	}
	auto sent = keysOf(secrets.sent);
	if (!sent) {
		return sent.moveError();
	}

	return apsio::Result<TlsLink>{types::okTag, in_place, received.moveResult(), sent.moveResult()};
}


bool
TlsLink::canBeHandedOver() const noexcept {
	auto const* const writer = std::get_if<TlsRecordWriter>(&_writer);
	return writer && writer->keys().number() == 0 && _reader.keys().number() == 0;
}


void
TlsLink::describe(TlsSecrets& dest) const noexcept {
	auto const copy = [](TlsTrafficKeys const& keys, TlsSecrets::Direction& direction) {
		direction.number = keys.number();
		std::memcpy(direction.secret, keys.secret().dataAddress(), keys.secret().size());
	};
	copy(_reader.keys(), dest.received);
	copy(std::get<TlsRecordWriter>(_writer).keys(), dest.sent);
	dest.cipher = _reader.keys().cipher();
}


void
TlsLink::useKernel([[maybe_unused]] NativeSocket socket) noexcept {
#if defined(__linux__)
	// With another process the socket can have it already
	setsockopt(socket, IPPROTO_TCP, UlpOption, "tls", sizeof("tls"));
	auto* const writer = std::get_if<TlsRecordWriter>(&_writer);
	if (writer && giveToKernel(socket, writer->keys()) == 0) {
		auto keys = mv(*writer).release();
		_writer.emplace<TlsTrafficKeys>(mv(keys));
	}
#endif
}


apsio::Result<size_t>
TlsLink::open(TlsCiphers& ciphers, MutableMemoryView& arrived, MutableMemoryView dest, MemoryView& rest,
			  bool& isEnd) noexcept {
	size_t written = 0;
	while (!isEnd && written < dest.size() && !arrived.empty()) {
		auto maybeOpened = _reader.open(ciphers, arrived, dest.slice(written, dest.size()));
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
		isEnd = (opened.kind == TlsOpened::Kind::End);
	}
	return apsio::Result<size_t>{types::okTag, written};
}


apsio::Result<MemoryView>
TlsLink::seal(TlsCiphers& ciphers, MemoryView text, MutableMemoryView dest) noexcept {
	auto& writer = std::get<TlsRecordWriter>(_writer);
	size_t size = 0;
	if (_owesNewKeys.isSet.exchange(false)) {
		auto maybeUpdate = writer.sealKeyUpdate(ciphers, dest);
		if (!maybeUpdate) {
			return maybeUpdate.moveError();
		}
		size = (*maybeUpdate).size();
	}

	for (size_t begin = 0; begin < text.size(); begin += TlsRecord::MaxTextSize) {
		auto const part = text.slice(begin, std::min<size_t>(begin + TlsRecord::MaxTextSize, text.size()));
		auto maybeRecord = writer.seal(ciphers, TlsContent::Data, part, dest.slice(size, dest.size()));
		if (!maybeRecord) {
			return maybeRecord.moveError();
		}
		size += (*maybeRecord).size();
	}
	return apsio::Result<MemoryView>{types::okTag, dest.slice(0, size)};
}


asio::error_code
TlsLink::renewKernelKeys([[maybe_unused]] NativeSocket socket) noexcept {
	if (!_owesNewKeys.isSet.exchange(false)) {
		return {};
	}

#if defined(__linux__)
	if (auto const error = sendKeyUpdate(socket); error != 0) {
		_owesNewKeys.isSet.store(true);  // If the socket was full, this is tried again
		return {error, asio::error::get_system_category()};
	}

	auto& keys = std::get<TlsTrafficKeys>(_writer);
	if (!keys.update()) {
		return std::make_error_code(std::errc::protocol_error);
	}
	// The kernel was asked before whether it can do this, see probeKernelTls. If it can not after all, the connection has
	// to end, as the client expects new keys
	return {giveToKernel(socket, keys), asio::error::get_system_category()};
#else
	return asio::error::operation_not_supported;
#endif
}
