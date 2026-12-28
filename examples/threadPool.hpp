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
 * Threads for a server to use, @see apsio::Workers
 *	@file		examples/threadPool.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_EXAMPLES_THREADPOOL_HPP
#define APSIO_EXAMPLES_THREADPOOL_HPP

#include <apsio/workers.hpp>

#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <thread>
#include <utility>  // std::exchange
#include <vector>


/// A number of threads that do tasks in the order in which they came. When it ends, it waits until all are done.
class ThreadPool final : public apsio::Executor {
public:
	explicit ThreadPool(std::size_t size) {
		for (std::size_t i = 0; i < size; ++i) {
			_threads.emplace_back([this]() { work(); });
		}
	}

	~ThreadPool() {
		{
			auto const lock = std::lock_guard{_mutex};
			_isEnding = true;
		}
		_hasWork.notify_all();
		for (auto& thread : _threads) {
			thread.join();
		}
	}

	ThreadPool(ThreadPool const&) = delete;
	ThreadPool& operator= (ThreadPool const&) = delete;

	void
	execute(apsio::Task& task) noexcept override {
		{
			auto const lock = std::lock_guard{_mutex};
			task.next = nullptr;
			(_last ? _last->next : _first) = &task;
			_last = &task;
		}
		_hasWork.notify_one();
	}

private:
	void
	work() noexcept {
		while (auto* const task = waitForTask()) {
			task->run();
		}
	}

	/// @return Null if there will be no more.
	apsio::Task*
	waitForTask() noexcept {
		auto lock = std::unique_lock{_mutex};
		_hasWork.wait(lock, [this]() { return _first || _isEnding; });
		auto* const task = _first;
		if (task) {
			_first = std::exchange(task->next, nullptr);
			if (!_first) {
				_last = nullptr;
			}
		}
		return task;
	}

	std::mutex					_mutex;
	std::condition_variable		_hasWork;
	apsio::Task*				_first{nullptr};
	apsio::Task*				_last{nullptr};
	bool						_isEnding{false};
	std::vector<std::thread>	_threads;
};

#endif  // APSIO_EXAMPLES_THREADPOOL_HPP
