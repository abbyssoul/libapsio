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


asio::error_code
impl::takeConnection(NativeSocket		socket,
					 Socket&			connection,
					 TlsSecrets&		secrets,
					 MutableMemoryView& arrived) noexcept {
	auto text = HandOverMessage;
	auto const peeked = ::recv(socket, text.data(), text.size(), MSG_PEEK | MSG_DONTWAIT);
	if (peeked != static_cast<ssize_t>(text.size()) || text != HandOverMessage) {
		return {};  // The gateway copies the messages of the client, or there is an error that the next read finds
	}

	std::array<iovec, 3> data{{{text.data(), text.size()},
							   {&secrets, sizeof(secrets)},
							   {arrived.dataAddress(), TlsRecord::MaxSize}}};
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

	auto taken = Socket{descriptorOf(message)};
	if (!taken.isOpen()) {
		return asio::error::bad_descriptor;
	}

	// The gateway sends all of it at once, so there is no more to wait for
	auto const isWhole = static_cast<size_t>(received) == text.size() + sizeof(secrets) + secrets.arrivedSize;
	sockaddr_storage address{};
	socklen_t size = sizeof(address);
	if (!isWhole || secrets.arrivedSize > TlsRecord::MaxSize ||
		getpeername(taken.native(), reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
		(address.ss_family != AF_INET && address.ss_family != AF_INET6)) {
		return asio::error::invalid_argument;
	}
	if (auto const ec = setNonBlocking(taken.native())) {
		return ec;
	}

	arrived = arrived.slice(0, secrets.arrivedSize);
	connection = mv(taken);
	return {};
}


asio::error_code
impl::confirmHandOver(NativeSocket socket) noexcept {
	auto const sent = ::send(socket, HandOverMessage.data(), HandOverMessage.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
	return sent == static_cast<ssize_t>(HandOverMessage.size()) ? asio::error_code{} : lastError();
}

#endif  // APSIO_WITH_TLS

#endif  // __linux__
