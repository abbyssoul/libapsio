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
 *	@file		src/socket.cpp
 ******************************************************************************/
#include "socket.hpp"

#include "pipes.hpp"  // NoSigPipe

#include <algorithm>  // std::min
#include <limits>

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#endif


using namespace Solace;
using namespace apsio::impl;


namespace {

#ifdef _WIN32

using Size = int;
constexpr int Flags = 0;

int lastError() noexcept { return ::WSAGetLastError(); }
bool isInterrupted([[maybe_unused]] int error) noexcept { return false; }

#else

using Size = size_t;
#if defined(MSG_NOSIGNAL)
constexpr int Flags = MSG_NOSIGNAL;
#else
constexpr int Flags = 0;  // An option of the socket is set instead
#endif

int lastError() noexcept { return errno; }
bool isInterrupted(int error) noexcept { return error == EINTR; }

#endif

/// Largest size that all systems accept.
Size
sizeOf(size_t size) noexcept {
	return static_cast<Size>(std::min<size_t>(size, std::numeric_limits<int>::max()));
}

/// Repeat a call that a signal has interrupted.
template <typename Call>
auto
callSystem(Call&& call, asio::error_code& ec) noexcept {
	while (true) {
		auto const result = call();
		if (result >= 0) {
			ec = {};
			return result;
		}
		auto const error = lastError();
		if (!isInterrupted(error)) {
			ec = {error, asio::error::get_system_category()};
			return result;
		}
	}
}

/// What every new socket needs. Linux does most of it when it makes one.
void
prepare([[maybe_unused]] Socket& socket, [[maybe_unused]] asio::error_code& ec) noexcept {
#if !defined(__linux__)
#if !defined(_WIN32)
	::fcntl(socket.native(), F_SETFD, FD_CLOEXEC);
#endif
#if defined(SO_NOSIGPIPE)
	int const isWithoutSignal = 1;
	::setsockopt(socket.native(), SOL_SOCKET, SO_NOSIGPIPE, &isWithoutSignal, sizeof(isWithoutSignal));
#endif
	ec = setNonBlocking(socket.native());
	if (ec) {
		socket.close();
	}
#endif
}


Socket
openSocket(int family, asio::error_code& ec) noexcept {
#if defined(_WIN32)
	auto socket = Socket{::WSASocketW(family, SOCK_STREAM, 0, nullptr, 0, WSA_FLAG_OVERLAPPED)};
	ec = socket.isOpen() ? asio::error_code{} : asio::error_code{lastError(), asio::error::get_system_category()};
#elif defined(__linux__)
	auto socket = Socket{callSystem([&]() {
		return ::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	}, ec)};
#else
	auto socket = Socket{callSystem([&]() { return ::socket(family, SOCK_STREAM, 0); }, ec)};
#endif
	if (!ec) {
		prepare(socket, ec);
	}
	return socket;
}

}  // anonymous namespace


size_t
apsio::impl::receiveSome(NativeSocket socket, MutableMemoryView dest, asio::error_code& ec) noexcept {
	auto* const bytes = reinterpret_cast<char*>(dest.dataAddress());
	auto const size = callSystem([&]() { return ::recv(socket, bytes, sizeOf(dest.size()), 0); }, ec);
	if (size == 0 && !dest.empty()) {
		ec = asio::error::eof;
	}

	return size > 0 ? static_cast<size_t>(size) : 0;
}


size_t
apsio::impl::sendSome(NativeSocket socket, MemoryView data, asio::error_code& ec) noexcept {
	auto const* const bytes = reinterpret_cast<char const*>(data.dataAddress());
	auto const size = callSystem([&]() { return ::send(socket, bytes, sizeOf(data.size()), Flags); }, ec);

	return size > 0 ? static_cast<size_t>(size) : 0;
}


bool
apsio::impl::hasArrived(NativeSocket socket) noexcept {
	auto ec = asio::error_code{};
	char first;
	callSystem([&]() { return ::recv(socket, &first, 1, MSG_PEEK); }, ec);
	return !isBusy(ec);
}


bool
apsio::impl::hasPeerLeft([[maybe_unused]] NativeSocket socket) noexcept {
#if defined(__linux__)
	auto state = pollfd{socket, POLLRDHUP, 0};
	return ::poll(&state, 1, 0) > 0;
#else
	return false;
#endif
}


Socket
apsio::impl::bindSocket(asio::detail::socket_addr_type const& address, size_t size, asio::error_code& ec) noexcept {
	auto const family = int{address.sa_family};
	auto socket = openSocket(family, ec);
	if (ec) {
		return {};
	}

#ifdef _WIN32
	if (family == AF_INET6) {  // Other systems accept IPv4 there too, unless they are told not to
		DWORD const isForOneOnly = 0;
		::setsockopt(socket.native(), IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char const*>(&isForOneOnly),
					 sizeof(isForOneOnly));
	}
#else
	// A server that was stopped can start again at once, while the system still remembers its connections. A port that
	// somebody listens on stays in use. On Windows it would be taken over, and there is no need for this option.
	if (family != AF_UNIX) {
		int const isReused = 1;
		callSystem([&]() {
			return ::setsockopt(socket.native(), SOL_SOCKET, SO_REUSEADDR, &isReused, sizeof(isReused));
		}, ec);
	}
#endif
	if (!ec) {
		callSystem([&]() { return ::bind(socket.native(), &address, static_cast<socklen_t>(size)); }, ec);
	}
	return ec ? Socket{} : mv(socket);
}


Socket
apsio::impl::connectSocket(asio::detail::socket_addr_type const& address, size_t size, asio::error_code& ec) noexcept {
	auto socket = openSocket(int{address.sa_family}, ec);
	if (ec) {
		return {};
	}

#ifdef _WIN32  // There, a socket that does not wait only begins to connect
	u_long isNonBlocking = 0;
	callSystem([&]() { return ::ioctlsocket(socket.native(), FIONBIO, &isNonBlocking); }, ec);
#endif
	if (!ec) {
		callSystem([&]() { return ::connect(socket.native(), &address, static_cast<socklen_t>(size)); }, ec);
	}
#ifdef _WIN32
	if (!ec) {
		ec = setNonBlocking(socket.native());
	}
#endif
	return ec ? Socket{} : mv(socket);
}


asio::error_code
apsio::impl::startListening(NativeSocket socket, int backlog) noexcept {
	asio::error_code ec;
	callSystem([&]() { return ::listen(socket, backlog); }, ec);
	return ec;
}


Socket
apsio::impl::acceptConnection(NativeSocket listener, asio::error_code& ec) noexcept {
#if defined(__linux__)
	return Socket{callSystem([&]() { return ::accept4(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC); }, ec)};
#else
#ifdef _WIN32
	auto connection = Socket{::accept(listener, nullptr, nullptr)};
	ec = connection.isOpen() ? asio::error_code{} : asio::error_code{lastError(), asio::error::get_system_category()};
#else
	auto connection = Socket{callSystem([&]() { return ::accept(listener, nullptr, nullptr); }, ec)};
#endif
	if (!ec) {
		prepare(connection, ec);
	}
	return connection;
#endif
}


void
apsio::impl::setOption(NativeSocket socket, int level, int option, int value) noexcept {
	::setsockopt(socket, level, option, reinterpret_cast<char const*>(&value), sizeof(value));
}


asio::error_code
apsio::impl::setNonBlocking(NativeSocket socket) noexcept {
	asio::error_code ec;
#ifdef _WIN32
	u_long isNonBlocking = 1;
	callSystem([&]() { return ::ioctlsocket(socket, FIONBIO, &isNonBlocking); }, ec);
#else
	auto const flags = callSystem([&]() { return ::fcntl(socket, F_GETFL, 0); }, ec);
	if (!ec && (flags & O_NONBLOCK) == 0) {
		callSystem([&]() { return ::fcntl(socket, F_SETFL, flags | O_NONBLOCK); }, ec);
	}
#endif
	return ec;
}


size_t
Socket::receive(MutableMemoryView dest, asio::error_code& ec) const noexcept { return receiveSome(_socket, dest, ec); }


size_t
Socket::send(MemoryView data, asio::error_code& ec) const noexcept { return sendSome(_socket, data, ec); }


void
Socket::shutdown() const noexcept {
#ifdef _WIN32
	::shutdown(_socket, SD_BOTH);
#else
	auto const guard = NoSigPipe{};	 // As in close
	::shutdown(_socket, SHUT_RDWR);
#endif
}


void
Socket::resetOnClose() const noexcept {
	auto option = ::linger{};
	option.l_onoff = 1;
	option.l_linger = 0;
	::setsockopt(_socket, SOL_SOCKET, SO_LINGER, reinterpret_cast<char const*>(&option), sizeof(option));
}


void
Socket::close() noexcept {
	auto const socket = release();
	if (socket == None) {
		return;
	}

#ifdef _WIN32
	::closesocket(socket);
#else
	auto const guard = NoSigPipe{};  // The kernel sends what it has encrypted already, and the peer may be gone
	::close(socket);
#endif
}
