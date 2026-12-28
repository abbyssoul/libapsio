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
	if (!ec) {
		::fcntl(connection.native(), F_SETFD, FD_CLOEXEC);
	}
#endif
#if defined(SO_NOSIGPIPE)
	int const isWithoutSignal = 1;
	if (!ec) {
		::setsockopt(connection.native(), SOL_SOCKET, SO_NOSIGPIPE, &isWithoutSignal, sizeof(isWithoutSignal));
	}
#endif
	if (!ec) {
		ec = setNonBlocking(connection.native());
	}
	return ec ? Socket{} : mv(connection);
#endif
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
