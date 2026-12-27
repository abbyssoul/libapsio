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

#include "socketPeer.hpp"  // peerOf

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>  // memcpy


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


#if defined(APSIO_WITH_TLS)

namespace {

asio::error_code
lastError() noexcept {
	return {errno, asio::error::get_system_category()};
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
impl::sendConnection(int socket, int connection, TlsSecrets const& secrets, MemoryView arrived) noexcept {
	auto text = HandOverMessage;
	std::array<iovec, 3> data{{{text.data(), text.size()},
							   {const_cast<TlsSecrets*>(&secrets), sizeof(secrets)},
							   {const_cast<byte*>(arrived.begin()), arrived.size()}}};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
	auto message = msghdr{};
	message.msg_iov = data.data();
	message.msg_iovlen = data.size();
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

	return (static_cast<size_t>(sent) == text.size() + sizeof(secrets) + arrived.size()) ? asio::error_code{}
																						 : asio::error::message_size;
}

#endif  // APSIO_WITH_TLS


GatewaySocket::GatewaySocket(asio::local::stream_protocol::socket&& connection, uint32 gatewayUid,
							 [[maybe_unused]] Workspace workspace, Log log)
#if defined(APSIO_WITH_TLS)
	: _connection{next_layer_type{connection.get_executor()}, mv(workspace), log}
#else
	: _connection{next_layer_type{connection.get_executor()}}
#endif
	, _control{connection.get_executor()}
	, _peer{peerOf(connection)}
	, _isGateway{_peer.user && (*_peer.user).uid == gatewayUid}
	, _log{log}
{
	next_layer() = mv(connection);
}


#if !defined(APSIO_WITH_TLS)

asio::error_code
GatewaySocket::takeConnection() {
	return {};  // It closes the Unix socket because of what is no message. Then the gateway copies
}

#else

asio::error_code
GatewaySocket::takeConnection() {
	auto text = HandOverMessage;
	auto const socket = next_layer().native_handle();
	auto const peeked = ::recv(socket, text.data(), text.size(), MSG_PEEK | MSG_DONTWAIT);
	if (peeked != static_cast<ssize_t>(text.size()) || text != HandOverMessage) {
		return {};  // The gateway copies the messages of the client, or there is an error that the next read finds
	}

	auto secrets = TlsSecrets{};
	std::array<byte, TlsRecord::MaxSize> arrived;  // Still encrypted
	std::array<iovec, 3> data{{{text.data(), text.size()}, {&secrets, sizeof(secrets)}, {arrived.data(), arrived.size()}}};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
	auto message = msghdr{};
	message.msg_iov = data.data();
	message.msg_iovlen = data.size();
	message.msg_control = control;
	message.msg_controllen = sizeof(control);
	auto const received = ::recvmsg(socket, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
	if (received < 0) {
		return lastError();
	}

	auto const descriptor = descriptorOf(message);
	if (descriptor < 0) {
		return asio::error::bad_descriptor;
	}

	// The gateway sends all of it at once, so there is no more to wait for
	auto const isWhole = static_cast<size_t>(received) == text.size() + sizeof(secrets) + secrets.arrivedSize;
	sockaddr_storage address{};
	socklen_t size = sizeof(address);
	asio::error_code ec = asio::error::invalid_argument;
	if (isWhole && getpeername(descriptor, reinterpret_cast<sockaddr*>(&address), &size) == 0 &&
		(address.ss_family == AF_INET || address.ss_family == AF_INET6)) {
		_control = mv(next_layer());
		next_layer() = next_layer_type{_control.get_executor()};
		auto const assign = [&]() { next_layer().assign({address.ss_family, IPPROTO_TCP}, descriptor, ec); };
		if (runsOutOfMemory(assign)) {  // Then the descriptor is still ours to close
			ec = asio::error::no_memory;
		}
	}
	if (ec) {
		::close(descriptor);
		return ec;
	}

	// Nothing is encrypted before the gateway knows that it must not use the keys any more
	ec = _connection.begin(secrets, wrapMemory(arrived.data(), arrived.size()).slice(0, secrets.arrivedSize));
	if (ec) {
		return ec;
	}
	if (::send(_control.native_handle(), HandOverMessage.data(), HandOverMessage.size(),
			   MSG_NOSIGNAL | MSG_DONTWAIT) != static_cast<ssize_t>(HandOverMessage.size())) {
		return lastError();
	}

	_log.info("The gateway has handed a connection over");
	watchGateway();
	return {};
}

#endif  // APSIO_WITH_TLS


void
GatewaySocket::watchGateway() {
	_control.async_wait(asio::socket_base::wait_read, [this, lifetime = std::weak_ptr<void>{_lifetime}]
													  (asio::error_code const& ec) {
		if (ec || lifetime.expired()) {
			return;
		}

		// The gateway sends nothing more, so this is the end. The session notices it as it reads or writes
		asio::error_code ignored;
		next_layer().shutdown(asio::socket_base::shutdown_both, ignored);
	});
}

#endif  // __linux__
