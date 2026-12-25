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

#include <solace/assert.hpp>
#include <solace/error.hpp>
#include <solace/utils.hpp>

#include <asio/bind_allocator.hpp>
#include <asio/post.hpp>

#include <algorithm>
#include <cstddef>
#include <exception>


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


/// Gives Asio the storage of the pool. Asio frees it before it calls the handler, which can then post the next one.
template <typename T>
struct BufferPool::DeliveryAllocator {
	using value_type = T;

	explicit DeliveryAllocator(std::shared_ptr<DeliveryStorage> memory) noexcept
		: storage{mv(memory)} {}

	template <typename U>
	DeliveryAllocator(DeliveryAllocator<U> const& other) noexcept  // NOLINT(runtime/explicit): allocators convert
		: storage{other.storage} {}

	T* allocate(std::size_t count) noexcept {
		static_assert(sizeof(T) <= sizeof(DeliveryStorage) && alignof(T) <= alignof(DeliveryStorage));
		assertTrue(count == 1, "BufferPool: one handler at a time");

		return static_cast<T*>(static_cast<void*>(storage->bytes));
	}

	void deallocate(T*, std::size_t) noexcept {}

	template <typename U>
	bool operator== (DeliveryAllocator<U> const& other) const noexcept {
		return storage == other.storage;
	}

	std::shared_ptr<DeliveryStorage> storage;
};


BufferPool::BufferPool(asio::io_context& iocontext, MemoryManager& memoryManager)
	: _iocontext{iocontext}
	, _memoryManager{memoryManager}
	, _deliveryStorage{std::make_shared<DeliveryStorage>()} {}


BufferPool::~BufferPool() {
	while (_firstWaiting) {  // One by one: if each destroyed the next, a long queue would exhaust the stack
		removeFirst();
	}
}


void
BufferPool::take(size_type size, std::shared_ptr<Receiver> receiver) {
	assertTrue(!receiver->_isWaiting, "BufferPool::take(): already waiting");

	if (!_firstWaiting) {
		auto maybeBuffer = tryTake(size);
		if (maybeBuffer || _lentCount == 0) {
			receiver->onBuffer(mv(maybeBuffer));
			return;
		}
	}

	receiver->_sizeWanted = size;
	receiver->_isWaiting  = true;
	auto* const last	  = receiver.get();
	(_lastWaiting ? _lastWaiting->_nextWaiting : _firstWaiting) = mv(receiver);
	_lastWaiting												= last;
}


std::shared_ptr<BufferPool::Receiver>
BufferPool::removeFirst() noexcept {
	auto first	  = mv(_firstWaiting);
	_firstWaiting = mv(first->_nextWaiting);
	if (!_firstWaiting) {
		_lastWaiting = nullptr;
	}
	first->_isWaiting = false;

	return first;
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
	} catch (std::exception const&) {
		// No memory to keep a list: free the buffer. Whoever waits can get that memory
		auto const freed = MemoryResource{mv(memory)};
	}

	if (_firstWaiting) {
		postDelivery();
	}
}


void
BufferPool::postDelivery() noexcept {
	if (_isDeliveryPosted) {
		return;
	}

	_isDeliveryPosted = true;
	asio::post(_iocontext,
			   asio::bind_allocator(DeliveryAllocator<std::byte>{_deliveryStorage}, [weakPool = weak_from_this()]() {
				   if (auto const pool = weakPool.lock()) {
					   pool->_isDeliveryPosted = false;
					   pool->deliver();
				   }
			   }));
}


void
BufferPool::deliver() {
	if (!_firstWaiting) {
		return;
	}

	auto maybeBuffer = tryTake(_firstWaiting->_sizeWanted);
	if (!maybeBuffer && _lentCount > 0) {  // The next one that is given back leads here again
		return;
	}

	auto const receiver = removeFirst();
	if (_firstWaiting) {  // There can be enough for more of them
		postDelivery();
	}
	receiver->onBuffer(mv(maybeBuffer));
}
