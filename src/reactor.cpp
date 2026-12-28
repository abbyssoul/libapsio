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

#include <solace/posixErrorDomain.hpp>

#if defined(__linux__)
#include <unistd.h>

#include <cerrno>
#endif

#include <new>
#include <utility>  // std::exchange


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


#if defined(__linux__)

EpollReactor::EpollReactor(asio::io_context& iocontext, int descriptor, Listener& listener)
	: _descriptor{iocontext, descriptor}
	, _listener{listener}
	, _waiting{std::make_shared<Waiting>()}
{
	_waiting->reactor = this;
}


EpollReactor::~EpollReactor() { _waiting->reactor = nullptr; }


apsio::Result<std::unique_ptr<EpollReactor>>
EpollReactor::make(asio::io_context& iocontext, Listener& listener) {
	auto const descriptor = ::epoll_create1(EPOLL_CLOEXEC);
	if (descriptor < 0) {
		return fromAsioError({errno, asio::error::get_system_category()});
	}

	auto reactor = std::unique_ptr<EpollReactor>{};
	try {
		reactor.reset(new EpollReactor{iocontext, descriptor, listener});
	} catch (std::exception const&) {  // No memory, or Asio can not watch another descriptor
		::close(descriptor);
		return makeError(GenericError::NOMEM, "reactor");
	}

	return apsio::Result<std::unique_ptr<EpollReactor>>{types::okTag, mv(reactor)};
}


asio::error_code
EpollReactor::control(int operation, NativeSocket socket, Handle handle, Interest interest) noexcept {
	auto event = epoll_event{};
	event.events = (interest.read ? EPOLLIN : 0U) | (interest.write ? EPOLLOUT : 0U);
	event.data.u64 = handle.pack();

	return ::epoll_ctl(_descriptor.native_handle(), operation, socket, &event) == 0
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
EpollReactor::poll() noexcept {
	auto const count = ::epoll_wait(_descriptor.native_handle(), _found.data(), static_cast<int>(MaxEvents), 0);
	if (count <= 0) {
		return {};
	}

	auto const size = static_cast<size_t>(count);
	for (size_t i = 0; i < size; ++i) {
		auto const& found = _found[i];
		_events[i] = {Handle::unpack(found.data.u64), (found.events & EPOLLIN) != 0, (found.events & EPOLLOUT) != 0,
					  (found.events & (EPOLLHUP | EPOLLERR)) != 0};
	}
	return std::span{_events}.first(size);
}


bool
EpollReactor::arm() noexcept {
	_isWanted = true;
	if (_isArmed) {
		return true;
	}

	_isArmed = true;
	auto const isWithoutMemory = runsOutOfMemory([this]() {
		_descriptor.async_wait(asio::posix::descriptor_base::wait_read,
							   within(_waiting->storage, [waiting = _waiting](asio::error_code const& ec) {
			auto* const reactor = waiting->reactor;
			if (!reactor) {
				return;
			}

			reactor->_isArmed = false;
			// If it was cancelled, somebody may want it again since then
			if (reactor->_isWanted && (!ec || !reactor->arm())) {
				reactor->_isWanted = false;
				reactor->_listener.onEvents();
			}
		}));
	});
	if (isWithoutMemory) {
		_isArmed = false;
	}
	return _isArmed;
}


void
EpollReactor::disarm() noexcept {
	_isWanted = false;
	if (_isArmed) {
		asio::error_code ignored;
		_descriptor.cancel(ignored);
	}
}

#endif  // __linux__


apsio::Result<std::unique_ptr<AsioReactor>>
AsioReactor::make(asio::io_context& iocontext, Listener& listener) {
	auto reactor = std::unique_ptr<AsioReactor>{new (std::nothrow) AsioReactor{iocontext, listener}};
	if (!reactor) {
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


std::span<Event const>
AsioReactor::poll() noexcept {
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

	_isArmed = _ready.empty();
	return _isArmed;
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
	if (std::exchange(reactor->_isArmed, false)) {
		reactor->_listener.onEvents();
	}
}
