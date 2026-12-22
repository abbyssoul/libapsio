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
#pragma once
#ifndef APSIO_SRC_IOTHREADS_HPP
#define APSIO_SRC_IOTHREADS_HPP

#include "asio_utils.hpp"

#include <solace/types.hpp>
#include <solace/utils.hpp>

#include <asio/post.hpp>
#include <asio/thread_pool.hpp>

#include <optional>


namespace apsio {
namespace impl {

/**
 * Threads that wait for files, so that the thread of the server does not have to. They are started when they are first
 * needed. Destroying this waits for what is running, and drops what has not begun.
 */
struct IoThreads {
	explicit IoThreads(Solace::uint16 count) noexcept
		: _count{count}
	{}

	/// Whether there are any. Otherwise the server's thread has to do everything.
	bool isEnabled() const noexcept { return _count > 0; }

	/// Run a function on one of the threads.
	template <typename Function>
	void
	run(Function&& function) {
		if (!_threads) {
			_threads.emplace(_count);
		}
		asio::post(*_threads, Solace::fwd<Function>(function));
	}

private:
	Solace::uint16						_count;
	std::optional<asio::thread_pool>	_threads;
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_IOTHREADS_HPP
