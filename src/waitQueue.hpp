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
 * libapsio: intrusive FIFO wait queue that takes no memory to enqueue.
 *	@file		src/waitQueue.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_WAITQUEUE_HPP
#define APSIO_SRC_WAITQUEUE_HPP

#include "levels.hpp"

#include <solace/utils.hpp>  // mv

#include <memory>


namespace apsio::impl {

/**
 * Non-allocating intrusive FIFO wait queue of shared_ptr<T>.
 * Each waiting entry owns the next one, so enqueueing can never fail.
 * T must declare `std::shared_ptr<T> _nextWaiting{}` and `bool _isWaiting{false}`,
 * granting access via `friend struct WaitQueue<T>;`.
 */
template <typename T>
struct WaitQueue {
	WaitQueue() noexcept = default;

	~WaitQueue() {
		while (_first) {  // One by one: a long queue would otherwise exhaust the stack on destruction
			pop();
		}
	}

	WaitQueue(WaitQueue const&) = delete;
	WaitQueue& operator= (WaitQueue const&) = delete;

	bool empty() const noexcept { return !_first; }
	T* front() const noexcept { return _first.get(); }

	/// How many wait. @see LevelCounter::take
	Level takeSize() noexcept { return _size.take(); }

	void push(std::shared_ptr<T> item) noexcept {
		item->_isWaiting = true;
		auto* const last = item.get();
		(_last ? _last->_nextWaiting : _first) = Solace::mv(item);
		_last = last;
		_size.add();
	}

	std::shared_ptr<T> pop() noexcept {
		auto first = Solace::mv(_first);
		_first = Solace::mv(first->_nextWaiting);
		if (!_first) {
			_last = nullptr;
		}
		first->_isWaiting = false;
		_size.remove();
		return first;
	}

private:
	std::shared_ptr<T>	_first{};
	T*					_last{nullptr};
	LevelCounter		_size{};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_WAITQUEUE_HPP
