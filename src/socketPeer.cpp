/*
*  Copyright (C) 2020 Ivan Ryabov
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
#include "socketPeer.hpp"

#include <asio/local/stream_protocol.hpp>

#ifndef _WIN32
#include <arpa/inet.h>  // inet_ntop
#include <netinet/in.h>
#include <sys/socket.h>  // SO_PEERCRED
#include <unistd.h>  // getpeereid
#endif
#if defined(__linux__)
#include <linux/sockios.h>  // SIOCOUTQ
#include <netinet/tcp.h>  // TCP_QUICKACK
#include <sys/ioctl.h>
#endif

#include <charconv>
#include <cstring>  // std::strlen


using namespace apsio;
using namespace apsio::impl;


void
apsio::impl::logLocalConnection(Log const& log, asio::detail::socket_type socket) {
	auto address = asio::local::stream_protocol::endpoint{};
	auto size = static_cast<socklen_t>(address.capacity());
	auto const isKnown = ::getpeername(socket, address.data(), &size) == 0;  // It may be gone already
	if (isKnown && static_cast<size_t>(size) <= address.capacity()) {
		address.resize(size);
	}
	log.info("Local connection from: '{}'", address.path());
}


Auth::Peer
apsio::impl::localPeerOf([[maybe_unused]] asio::detail::socket_type socket) noexcept {
#if defined(__linux__)
	ucred credentials{};
	socklen_t size = sizeof(credentials);
	if (getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
		size == sizeof(credentials) && credentials.uid != static_cast<uid_t>(-1)) {
		return {kasofs::User{credentials.uid, credentials.gid}};
	}
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
	// For a network socket, macOS can report success without an id: the option has another meaning there
	sockaddr_storage address{};
	socklen_t addressSize = sizeof(address);
	if (getsockname(socket, reinterpret_cast<sockaddr*>(&address), &addressSize) != 0 || address.ss_family != AF_UNIX) {
		return {};
	}
	uid_t uid = 0;
	gid_t gid = 0;
	if (getpeereid(socket, &uid, &gid) == 0) {
		return {kasofs::User{uid, gid}};
	}
#endif
	return {};
}


PeerName::PeerName(asio::detail::socket_type socket) noexcept {
	sockaddr_storage address{};
	socklen_t size = sizeof(address);
	if (::getpeername(socket, reinterpret_cast<sockaddr*>(&address), &size) != 0) {
		return;
	}

	auto const isV6 = (address.ss_family == AF_INET6);
	if (!isV6 && address.ss_family != AF_INET) {
		return;
	}

	auto const& v4 = reinterpret_cast<sockaddr_in const&>(address);
	auto const& v6 = reinterpret_cast<sockaddr_in6 const&>(address);
	auto* end = _text.data();
	if (isV6) {
		*end++ = '[';
	}
	auto const* const bytes = isV6 ? static_cast<void const*>(&v6.sin6_addr) : static_cast<void const*>(&v4.sin_addr);
	if (!::inet_ntop(address.ss_family, bytes, end, INET6_ADDRSTRLEN)) {
		return;
	}
	end += std::strlen(end);
	if (isV6) {
		*end++ = ']';
	}
	*end++ = ':';
	end = std::to_chars(end, _text.data() + _text.size(), ntohs(isV6 ? v6.sin6_port : v4.sin_port)).ptr;
	_size = static_cast<Solace::byte>(end - _text.data());
}


int
apsio::impl::unacknowledgedSize([[maybe_unused]] asio::detail::socket_type socket) noexcept {
#if defined(__linux__)
	int size = 0;
	return ::ioctl(socket, SIOCOUTQ, &size) == 0 ? size : 0;
#else
	return 0;
#endif
}
