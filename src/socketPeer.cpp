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

#ifndef _WIN32
#include <sys/socket.h>  // SO_PEERCRED
#include <unistd.h>  // getpeereid
#endif
#if defined(__linux__)
#include <linux/sockios.h>  // SIOCOUTQ
#include <netinet/in.h>
#include <netinet/tcp.h>  // TCP_QUICKACK
#include <sys/ioctl.h>
#endif


using namespace apsio;
using namespace apsio::impl;


void
apsio::logConnection(Log log, asio::local::stream_protocol::socket const& channel) {
	asio::error_code ec;  // The peer may be gone already
	auto const peer = channel.remote_endpoint(ec);
	log.info("Local connection from: '{}'", peer.path());
}


void
apsio::logConnection(Log log, asio::ip::tcp::socket const& channel) {
	asio::error_code ec;  // The peer may be gone already
	auto const peer = channel.remote_endpoint(ec);
	log.info("Remote connection from: '{}:{}'", peer.address().to_string(), peer.port());
}


Auth::Peer
apsio::peerOf(asio::local::stream_protocol::socket& channel) noexcept {
#if defined(__linux__)
	ucred credentials{};
	socklen_t size = sizeof(credentials);
	if (getsockopt(channel.native_handle(), SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
		size == sizeof(credentials)) {
		return {kasofs::User{credentials.uid, credentials.gid}};
	}
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
	uid_t uid = 0;
	gid_t gid = 0;
	if (getpeereid(channel.native_handle(), &uid, &gid) == 0) {
		return {kasofs::User{uid, gid}};
	}
#else
	(void)channel;
#endif
	return {};
}


Auth::Peer
apsio::peerOf(asio::ip::tcp::socket&) noexcept {
	return {};
}


void
apsio::impl::acknowledgeAtOnce([[maybe_unused]] asio::detail::socket_type socket) noexcept {
#if defined(__linux__)
	static bool const isLimited = [socket]() {  // The same for all connections
		int microseconds = 0;
		socklen_t size = sizeof(microseconds);
		return ::getsockopt(socket, IPPROTO_TCP, AckDelayOption, &microseconds, &size) == 0;
	}();
	if (!isLimited) {
		int const isQuick = 1;
		::setsockopt(socket, IPPROTO_TCP, TCP_QUICKACK, &isQuick, sizeof(isQuick));  // Without it, all is only slower
	}
#endif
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
