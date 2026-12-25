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
#include "handOver.hpp"

#if defined(__linux__)

#include "asyncServerSession.hpp"  // peerOf

#include <linux/tls.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>  // memcpy
#include <iostream>

#ifndef SOL_TLS
#define SOL_TLS 282
#endif


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace {

asio::error_code
lastError() noexcept {
	return {errno, asio::error::get_system_category()};
}


/// Whether the kernel encrypts and decrypts the data of a socket: 9P must not go over the network without that.
bool
isProtected(int connection) noexcept {
	for (auto const direction : {TLS_TX, TLS_RX}) {
		tls_crypto_info info{};
		socklen_t size = sizeof(info);
		if (getsockopt(connection, SOL_TLS, direction, &info, &size) != 0 || info.version != TLS_1_3_VERSION) {
			return false;
		}
	}
	return true;
}


/// The descriptor that comes with a message, or -1.
int
descriptorOf(msghdr& message) noexcept {
	auto* const header = CMSG_FIRSTHDR(&message);
	if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
		header->cmsg_len != CMSG_LEN(sizeof(int))) {
		return -1;
	}

	int descriptor = -1;
	memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor));
	return descriptor;
}

}  // anonymous namespace


asio::error_code
impl::sendConnection(int socket, int connection) noexcept {
	auto text = HandOverMessage;
	auto data = iovec{text.data(), text.size()};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
	auto message = msghdr{};
	message.msg_iov = &data;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);

	auto* const header = CMSG_FIRSTHDR(&message);
	header->cmsg_level = SOL_SOCKET;
	header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(header), &connection, sizeof(connection));

	auto const sent = ::sendmsg(socket, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
	if (sent < 0) {
		return lastError();
	}

	return (static_cast<size_t>(sent) == text.size()) ? asio::error_code{} : asio::error::message_size;
}


GatewaySocket::GatewaySocket(asio::local::stream_protocol::socket&& connection, uint32 gatewayUid)
	: _connection{connection.get_executor()}
	, _control{connection.get_executor()}
	, _peer{peerOf(connection)}
	, _isGateway{_peer.user && (*_peer.user).uid == gatewayUid}
{
	_connection = mv(connection);
}


asio::error_code
GatewaySocket::takeConnection() {
	auto text = HandOverMessage;
	auto const socket = _connection.native_handle();
	auto const peeked = ::recv(socket, text.data(), text.size(), MSG_PEEK | MSG_DONTWAIT);
	if (peeked != static_cast<ssize_t>(text.size()) || text != HandOverMessage) {
		return {};  // The gateway copies the messages of the client, or there is an error that the next read finds
	}

	auto data = iovec{text.data(), text.size()};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
	auto message = msghdr{};
	message.msg_iov = &data;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);
	if (::recvmsg(socket, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) < 0) {
		return lastError();
	}

	auto const descriptor = descriptorOf(message);
	if (descriptor < 0) {
		return asio::error::bad_descriptor;
	}

	sockaddr_storage address{};
	socklen_t size = sizeof(address);
	asio::error_code ec = asio::error::invalid_argument;
	if (getpeername(descriptor, reinterpret_cast<sockaddr*>(&address), &size) == 0 &&
		(address.ss_family == AF_INET || address.ss_family == AF_INET6) && isProtected(descriptor)) {
		_control = mv(_connection);
		_connection = next_layer_type{_control.get_executor()};
		auto const assign = [&]() { _connection.assign({address.ss_family, IPPROTO_TCP}, descriptor, ec); };
		if (runsOutOfMemory(assign)) {  // Then the descriptor is still ours to close
			ec = asio::error::no_memory;
		}
	}
	if (ec) {
		::close(descriptor);
		return ec;
	}

	if (::send(_control.native_handle(), HandOverMessage.data(), HandOverMessage.size(),
			   MSG_NOSIGNAL | MSG_DONTWAIT) != static_cast<ssize_t>(HandOverMessage.size())) {
		return lastError();
	}

	std::clog << "The gateway has handed a connection over" << std::endl;
	watchGateway();
	return {};
}


void
GatewaySocket::watchGateway() {
	_control.async_wait(asio::socket_base::wait_read, [this, lifetime = std::weak_ptr<void>{_lifetime}]
													  (asio::error_code const& ec) {
		if (ec || lifetime.expired()) {
			return;
		}

		// The gateway sends nothing more, so this is the end. The session notices it as it reads or writes
		asio::error_code ignored;
		_connection.shutdown(asio::socket_base::shutdown_both, ignored);
	});
}


asio::error_code
GatewaySocket::endOfData() noexcept {
	char text[256];
	auto data = iovec{text, sizeof(text)};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(unsigned char))] = {};
	auto message = msghdr{};
	message.msg_iov = &data;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);

	constexpr unsigned char Alert = 21;
	if (::recvmsg(_connection.native_handle(), &message, MSG_DONTWAIT) >= 0) {
		auto const* const header = CMSG_FIRSTHDR(&message);
		if (header && header->cmsg_level == SOL_TLS && header->cmsg_type == TLS_GET_RECORD_TYPE &&
			*CMSG_DATA(header) == Alert) {
			return asio::error::eof;
		}
	}

	// Most likely new keys: only OpenSSL in the gateway knows how to make them
	return asio::error::operation_not_supported;
}

#endif  // __linux__
