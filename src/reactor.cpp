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
 *	@file		src/reactor.cpp
 ******************************************************************************/
#include "reactor.hpp"

#include "asio_utils.hpp"
#include "outOfMemory.hpp"

#include <solace/posixErrorDomain.hpp>

#if defined(__linux__)
#include <sys/eventfd.h>
#include <unistd.h>

#include <algorithm>  // std::clamp
#include <cerrno>
#include <limits>
#endif

#include <exception>
#include <new>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


#if defined(__linux__)

EpollReactor::~EpollReactor() {
	::close(_wakeup);
	::close(_descriptor);
}


apsio::Result<std::unique_ptr<EpollReactor>>
EpollReactor::make() noexcept {
	auto const descriptor = ::epoll_create1(EPOLL_CLOEXEC);
	if (descriptor < 0) {
		return fromAsioError({errno, asio::error::get_system_category()});
	}
	auto const wakeup = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	if (wakeup < 0) {
		auto const ec = asio::error_code{errno, asio::error::get_system_category()};
		::close(descriptor);
		return fromAsioError(ec);
	}

	auto reactor = std::unique_ptr<EpollReactor>{new (std::nothrow) EpollReactor{descriptor, wakeup}};
	if (!reactor) {
		::close(wakeup);
		::close(descriptor);
		return makeError(GenericError::NOMEM, "reactor");
	}
	if (auto const ec = reactor->add(wakeup, {.kind = Handle::Kind::Wakeup}, {.read = true})) {
		return fromAsioError(ec);
	}

	return apsio::Result<std::unique_ptr<EpollReactor>>{types::okTag, mv(reactor)};
}


asio::error_code
EpollReactor::control(int operation, NativeSocket socket, Handle handle, Interest interest) noexcept {
	auto event = epoll_event{};
	event.events = (interest.read ? EPOLLIN : 0U) | (interest.write ? EPOLLOUT : 0U);
	event.data.u64 = handle.pack();

	return ::epoll_ctl(_descriptor, operation, socket, &event) == 0
			? asio::error_code{}
			: asio::error_code{errno, asio::error::get_system_category()};
}


asio::error_code
EpollReactor::add(NativeSocket socket, Handle handle, Interest interest) noexcept {
	return control(EPOLL_CTL_ADD, socket, handle, interest);
}


asio::error_code
EpollReactor::change(NativeSocket socket, Handle handle, Interest interest) noexcept {
	return control(EPOLL_CTL_MOD, socket, handle, interest);
}


void
EpollReactor::remove(NativeSocket socket) noexcept {
	control(EPOLL_CTL_DEL, socket, {}, {});
}


std::span<Event const>
EpollReactor::wait(std::chrono::milliseconds limit) noexcept {
	using Count = std::chrono::milliseconds::rep;
	auto const timeout = std::clamp<Count>(limit.count(), -1, std::numeric_limits<int>::max());
	auto const count = ::epoll_wait(_descriptor, _found.data(), static_cast<int>(MaxEvents), static_cast<int>(timeout));
	size_t size = 0;
	for (int i = 0; i < count; ++i) {
		auto const& found = _found[static_cast<size_t>(i)];
		auto const handle = Handle::unpack(found.data.u64);
		if (handle.kind == Handle::Kind::Wakeup) {
			eventfd_t ignored = 0;
			::eventfd_read(_wakeup, &ignored);
			continue;
		}
		_events[size++] = {handle, (found.events & EPOLLIN) != 0, (found.events & EPOLLOUT) != 0,
						   (found.events & (EPOLLHUP | EPOLLERR)) != 0};
	}
	return std::span{_events}.first(size);
}


void
EpollReactor::wake() noexcept {
	::eventfd_write(_wakeup, 1);  // It fails only if that was done very often, and then it can be read
}

#endif  // __linux__


apsio::Result<std::unique_ptr<AsioReactor>>
AsioReactor::make() noexcept {
	auto reactor = std::unique_ptr<AsioReactor>{};
	try {
		reactor.reset(new AsioReactor{});
	} catch (std::exception const&) {  // Asio has no memory, or no descriptors
		return makeError(GenericError::NOMEM, "reactor");
	}

	return apsio::Result<std::unique_ptr<AsioReactor>>{types::okTag, mv(reactor)};
}


AsioReactor::~AsioReactor() {
	while (!_watched.empty()) {
		remove(_watched.begin()->first);
	}
}


asio::error_code
AsioReactor::add(NativeSocket socket, Handle handle, Interest interest) noexcept {
	asio::error_code ec;
	auto const isWithoutMemory = runsOutOfMemory([&]() {
		auto watched = std::make_shared<Watched>(_iocontext, *this);
		watched->event.handle = handle;
		watched->interest = interest;
		// Asio does not look at the kind of address
		watched->socket.assign(asio::generic::seq_packet_protocol{AF_INET, 0}, socket, ec);
		if (ec) {
			return;
		}

		auto const isAdded = !runsOutOfMemory([&]() { _watched.emplace(socket, watched); });
		if (isAdded) {
			_idle.push(*watched);
		} else {
			ec = asio::error::no_memory;
			asio::error_code ignored;
			watched->socket.release(ignored);
		}
	});

	return isWithoutMemory ? asio::error_code{asio::error::no_memory} : ec;
}


asio::error_code
AsioReactor::change(NativeSocket socket, Handle handle, Interest interest) noexcept {
	auto const place = _watched.find(socket);
	if (place == _watched.end()) {
		return asio::error::not_found;
	}

	auto& watched = *place->second;
	watched.event.handle = handle;
	watched.interest = interest;
	if (!_idle.contains(watched)) {
		_idle.push(watched);
	}
	return {};
}


void
AsioReactor::remove(NativeSocket socket) noexcept {
	auto const place = _watched.find(socket);
	if (place == _watched.end()) {
		return;
	}

	auto const watched = mv(place->second);
	_watched.erase(place);
	watched->reactor = nullptr;
	_idle.remove(*watched);
	_ready.remove(*watched);
	asio::error_code ignored;
	watched->socket.release(ignored);  // The descriptor is not ours to close
}


void
AsioReactor::wake() noexcept {
	if (!_isWoken.exchange(true)) {	 // Otherwise wait has not returned since the last time, and will do so
		postWithin(_wakeupStorage, _iocontext, [this]() { _isWoken.store(false); });
	}
}


std::span<Event const>
AsioReactor::wait(std::chrono::milliseconds limit) noexcept {
	auto longest = limit;
	if (!arm() && (longest.count() < 0 || longest > RetryDelay)) {
		longest = RetryDelay;
	}
	if (_ready.empty() && longest.count() != 0) {
		if (longest.count() < 0) {
			_iocontext.run_one();
		} else {
			_iocontext.run_one_for(longest);
		}
	}
	_iocontext.poll();
	return takeReady();
}


std::span<Event const>
AsioReactor::takeReady() noexcept {
	size_t count = 0;
	while (count < MaxEvents) {
		auto* const watched = _ready.pop();
		if (!watched) {
			break;
		}

		auto& event = watched->event;
		event.isReadable = event.isReadable && watched->interest.read;
		event.isWritable = event.isWritable && watched->interest.write;
		if (event.isReadable || event.isWritable || event.isHungUp) {
			_events[count++] = event;
		}
		event = {.handle = event.handle};
		if (!_idle.contains(*watched)) {
			_idle.push(*watched);
		}
	}

	return std::span{_events}.first(count);
}


bool
AsioReactor::arm() noexcept {
	while (auto* const watched = _idle.pop()) {
		if (runsOutOfMemory([&]() { watched->wait(); })) {
			_idle.push(*watched);
			return false;
		}
	}
	return true;
}


void
AsioReactor::Watched::wait() {
	auto const begin = [this](auto type, OperationStorage& storage, bool Watched::*isWaiting, bool Event::*isReady) {
		this->*isWaiting = true;
		auto const isWithoutMemory = runsOutOfMemory([&]() {
			socket.async_wait(type, within(storage, [self = shared_from_this(), isWaiting, isReady]
													(asio::error_code const& ec) {
				self->onReady((*self).*isWaiting, self->event.*isReady, ec);
			}));
		});
		if (isWithoutMemory) {
			this->*isWaiting = false;
			throw std::bad_alloc{};
		}
	};

	if (interest.read && !isWaitingToRead && !event.isReadable) {
		begin(asio::socket_base::wait_read, readStorage, &Watched::isWaitingToRead, &Event::isReadable);
	}
	if (interest.write && !isWaitingToWrite && !event.isWritable) {
		begin(asio::socket_base::wait_write, writeStorage, &Watched::isWaitingToWrite, &Event::isWritable);
	}
}


void
AsioReactor::Watched::onReady(bool& isWaiting, bool& isReady, asio::error_code const& ec) noexcept {
	isWaiting = false;
	if (!reactor) {
		return;
	}

	(ec ? event.isHungUp : isReady) = true;
	if (!reactor->_ready.contains(*this)) {
		reactor->_ready.push(*this);
	}
}
