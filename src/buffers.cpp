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
#include "buffers.hpp"

#include <solace/error.hpp>
#include <solace/utils.hpp>

#include <asio/post.hpp>

#include <algorithm>
#include <exception>
#include <new>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


LentBuffer::LentBuffer(MemoryResource&& memory, std::weak_ptr<BufferPool> pool) noexcept
	: _memory{mv(memory)}
	, _pool{mv(pool)}
{}


LentBuffer::~LentBuffer() { giveBack(); }


LentBuffer&
LentBuffer::operator= (LentBuffer&& rhs) noexcept {
	_memory.swap(rhs._memory);
	_pool.swap(rhs._pool);

	return *this;
}


void
LentBuffer::giveBack() noexcept {
	if (empty()) {
		return;
	}

	auto memory = MemoryResource{mv(_memory)};
	if (auto const pool = _pool.lock()) {
		pool->giveBack(mv(memory));
	}
}


BufferPool::BufferPool(asio::io_context& iocontext, MemoryManager& memoryManager) noexcept
	: _iocontext{iocontext}
	, _memoryManager{memoryManager}
{}


void
BufferPool::take(size_type size, std::shared_ptr<Receiver> receiver) {
	if (!_waiting || _waiting->empty()) {
		auto maybeBuffer = tryTake(size);
		if (maybeBuffer || _lentCount == 0) {
			receiver->onBuffer(mv(maybeBuffer));
			return;
		}
	}

	try {
		if (!_waiting) {
			_waiting.emplace();
		}
		// Keep the receiver until the queue has space, so it can report allocation failure.
		auto& entry = _waiting->emplace_back();
		entry.size = size;
		entry.receiver = mv(receiver);
	} catch (std::bad_alloc const&) {
		receiver->onBuffer(makeError(GenericError::NOMEM, "BufferPool::take()"));
	}
}


apsio::Result<MemoryResource>
BufferPool::allocate(size_type size) noexcept {
	while (_memoryManager.limit() < size && !_idle.empty()) {
		_idleSize -= _idle.front().size();
		_idle.erase(_idle.begin());
	}

	return _memoryManager.allocate(size);
}


apsio::Result<LentBuffer>
BufferPool::tryTake(size_type size) {
	auto const rounded = (size + SizeStep - 1) / SizeStep * SizeStep;
	// A larger one would do, but then a small message could take the memory of many
	auto const found = std::find_if(_idle.rbegin(), _idle.rend(), [&](MemoryResource const& memory) {
		return memory.size() >= size && memory.size() <= 2 * rounded;
	});

	auto memory = MemoryResource{};
	if (found != _idle.rend()) {
		memory = mv(*found);
		_idle.erase(std::next(found).base());
		_idleSize -= memory.size();
	} else {
		// Leave some for new sessions, which do not wait
		auto const most = _memoryManager.capacity() - _memoryManager.capacity() / 8;
		if (_lentCount > 0 && (_lentSize > most || most - _lentSize < rounded)) {
			return makeError(GenericError::NOMEM, "buffer");
		}

		auto maybeMemory = allocate(rounded);
		if (!maybeMemory) {
			return maybeMemory.moveError();
		}
		memory = maybeMemory.moveResult();
	}

	_lentCount += 1;
	_lentSize += memory.size();
	return apsio::Result<LentBuffer>{types::okTag, in_place, mv(memory), weak_from_this()};
}


void
BufferPool::giveBack(MemoryResource&& memory) noexcept {
	auto const size = memory.size();
	_lentCount -= 1;
	_lentSize -= size;

	try {
		if (_idleSize + size <= MaxIdleSize) {
			_idle.push_back(mv(memory));
			_idleSize += size;
		} else {
			auto const freed = MemoryResource{mv(memory)};
		}
		serve();
	} catch (std::exception const&) {
		// No memory to keep a list: whoever waits is served when the next buffer comes back
	}
}


void
BufferPool::serve() {
	while (_waiting && !_waiting->empty()) {
		auto maybeBuffer = tryTake(_waiting->front().size);
		if (!maybeBuffer && _lentCount > 0) {
			return;
		}

		// Not at once: whoever gives a buffer back is in the middle of something
		asio::post(_iocontext, [receiver = mv(_waiting->front().receiver), buffer = mv(maybeBuffer)]() mutable {
			receiver->onBuffer(mv(buffer));
		});
		_waiting->pop_front();
	}
}
