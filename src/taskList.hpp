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
 * libapsio: tasks that other threads leave for the server
 *	@file		src/taskList.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TASKLIST_HPP
#define APSIO_SRC_TASKLIST_HPP

#include "apsio/workers.hpp"

#include <atomic>
#include <utility>  // std::exchange


namespace apsio::impl {

/// Tasks that any thread adds, and one takes. Neither needs memory or waits. It does not own them.
class TaskList {
public:
	void
	push(Task& task) noexcept {
		task.next = _last.load(std::memory_order_relaxed);
		while (!_last.compare_exchange_weak(task.next, &task)) {}
	}

	/// All that are there, linked in the order in which they were added.
	Task*
	takeAll() noexcept {
		Task* first = nullptr;
		for (auto* task = _last.exchange(nullptr); task != nullptr;) {
			auto* const earlier = std::exchange(task->next, first);
			first = task;
			task = earlier;
		}
		return first;
	}

	bool empty() const noexcept { return _last.load() == nullptr; }

private:
	std::atomic<Task*> _last{nullptr};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_TASKLIST_HPP
