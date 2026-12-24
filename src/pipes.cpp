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
#include "pipes.hpp"

#include <solace/utils.hpp>

#include <asio/error.hpp>

#include <new>  // std::bad_alloc

#if defined(__linux__)
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <ctime>
#endif


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


PipedData::PipedData(Ends pipe, std::shared_ptr<PipePool> pool) noexcept
	: _ends{pipe}
	, _pool{mv(pool)}
{}


PipedData::~PipedData() {
	_pool->giveBack(_ends, size == 0 && !isBroken);
}


size_t
PipePool::idleCount() const noexcept {
	auto const lock = std::lock_guard{_mutex};
	return _idle.size();
}


#if defined(__linux__)

namespace /*anonymous*/ {

void
closeEnds(PipedData::Ends pipe) noexcept {
	::close(pipe.read);
	::close(pipe.write);
}


/// Remove what was sent from the front of a view.
MemoryView
without(MemoryView data, size_t sent) noexcept {
	return data.slice(static_cast<MemoryView::size_type>(sent), data.size());
}


/// Send as much of a view as possible without waiting, and remove it from the view.
asio::error_code
sendFrom(MemoryView& data, int socket, int flags) noexcept {
	while (!data.empty()) {
		auto const sent = ::send(socket, data.dataAddress(), data.size(), flags | MSG_NOSIGNAL | MSG_DONTWAIT);
		if (sent >= 0) {
			data = without(data, static_cast<size_t>(sent));
		} else if (errno != EINTR) {
			return {errno, asio::error::get_system_category()};
		}
	}

	return {};
}

}  // anonymous namespace


PipePool::~PipePool() {
	for (auto const pipe : _idle) {
		closeEnds(pipe);
	}
}


std::shared_ptr<PipedData>
PipePool::take() noexcept {
	auto const lock = std::lock_guard{_mutex};
	auto ends = PipedData::Ends{};
	if (!_idle.empty()) {
		ends = _idle.back();
		_idle.pop_back();
	} else {
		int pipe[2];
		if (_count >= MaxPipes || ::pipe2(pipe, O_CLOEXEC) != 0) {
			return nullptr;
		}

		ends = {pipe[0], pipe[1]};
		if (::fcntl(ends.write, F_SETPIPE_SZ, Capacity) < Capacity) {  // The user has too many: small ones do not help
			closeEnds(ends);
			return nullptr;
		}
		_count += 1;
	}

	try {
		_idle.reserve(MaxPipes);
		return std::make_shared<PipedData>(ends, shared_from_this());  // Takes the pipe only if it does not throw
	} catch (std::bad_alloc const&) {
		closeEnds(ends);
		_count -= 1;
		return nullptr;
	}
}


void
PipePool::giveBack(PipedData::Ends pipe, bool isEmpty) noexcept {
	auto const lock = std::lock_guard{_mutex};
	if (isEmpty) {
		_idle.push_back(pipe);  // There is space for all of them since the first one was taken
	} else {
		closeEnds(pipe);
		_count -= 1;
	}
}


asio::error_code
PipedMessage::sendTo(int socket) noexcept {
	auto const hasMore = data->size > 0 || !tail.empty();
	if (auto const ec = sendFrom(head, socket, hasMore ? MSG_MORE : 0)) {
		return ec;
	}

	if (data->size > 0) {
		auto const guard = NoSigPipe{};
		auto limit = MaxAtOnce;
		while (data->size > 0) {
			if (limit == 0) {
				return {};
			}
			auto const size = std::min(limit, data->size);
			auto const isLast = size == data->size && tail.empty();
			auto const flags = SPLICE_F_MOVE | SPLICE_F_NONBLOCK | (isLast ? 0 : SPLICE_F_MORE);
			auto const sent = ::splice(data->output(), nullptr, socket, nullptr, size, flags);
			if (sent > 0) {
				data->size -= static_cast<size_t>(sent);
				limit -= static_cast<size_t>(sent);
			} else if (sent == 0) {  // It has less than it should
				data->isBroken = true;
				return asio::error::broken_pipe;
			} else if (errno != EINTR) {
				return {errno, asio::error::get_system_category()};
			}
		}
	}

	return sendFrom(tail, socket, 0);
}


NoSigPipe::NoSigPipe() noexcept {
	sigset_t signals;
	sigset_t previous;
	sigemptyset(&signals);
	sigaddset(&signals, SIGPIPE);
	_isBlockedByThis = pthread_sigmask(SIG_BLOCK, &signals, &previous) == 0 && sigismember(&previous, SIGPIPE) == 0;
}


NoSigPipe::~NoSigPipe() {
	if (!_isBlockedByThis) {
		return;
	}

	// The thread did not block it before, so one that is pending for it was raised meanwhile
	auto const error = errno;
	sigset_t signals;
	sigset_t pending;
	sigemptyset(&signals);
	sigaddset(&signals, SIGPIPE);
	if (sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1) {
		auto const noTime = timespec{};
		while (sigtimedwait(&signals, nullptr, &noTime) < 0 && errno == EINTR) {
		}
	}
	pthread_sigmask(SIG_UNBLOCK, &signals, nullptr);
	errno = error;
}

#else

PipePool::~PipePool() = default;


std::shared_ptr<PipedData>
PipePool::take() noexcept {
	return nullptr;
}


void
PipePool::giveBack(PipedData::Ends, bool) noexcept {}


asio::error_code
PipedMessage::sendTo([[maybe_unused]] int socket) noexcept {
	return asio::error::operation_not_supported;
}


NoSigPipe::NoSigPipe() noexcept = default;
NoSigPipe::~NoSigPipe() = default;

#endif  // __linux__
