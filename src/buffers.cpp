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

#include <algorithm>
#include <cstddef>
#include <exception>
#include <utility>  // std::exchange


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


ReservedMemory::ReservedMemory(size_type size, std::weak_ptr<BufferPool> pool) noexcept
	: _size{size}
	, _pool{mv(pool)}
{}


ReservedMemory::ReservedMemory(ReservedMemory&& rhs) noexcept
	: _size{std::exchange(rhs._size, 0)}
	, _pool{mv(rhs._pool)}
{}


ReservedMemory&
ReservedMemory::operator= (ReservedMemory&& rhs) noexcept {
	std::swap(_size, rhs._size);
	_pool.swap(rhs._pool);

	return *this;
}


ReservedMemory::~ReservedMemory() {
	auto const pool = _pool.lock();
	if (_size == 0 || !pool) {
		return;
	}

	pool->_reservedSize -= _size;
	if (pool->_firstWaiting) {
		pool->postDelivery();
	}
}


BufferPool::BufferPool(asio::io_context& iocontext, MemoryManager& memoryManager)
	: _iocontext{iocontext}
	, _memoryManager{memoryManager}
	, _deliveryStorage{std::make_shared<HandlerStorage>()} {}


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


bool
BufferPool::makeRoom(size_type size) noexcept {
	auto const hasRoom = [&]() {
		auto const limit = _memoryManager.limit();
		return limit >= _reservedSize && limit - _reservedSize >= size;
	};
	while (!hasRoom() && !_idle.empty()) {
		_idleSize -= _idle.front().size();
		_idle.erase(_idle.begin());
	}

	return hasRoom();
}


apsio::Result<MemoryResource>
BufferPool::allocate(size_type size) noexcept {
	if (!makeRoom(size)) {
		return makeError(GenericError::NOMEM, "buffer");
	}

	return _memoryManager.allocate(size);
}


apsio::Result<ReservedMemory>
BufferPool::reserve(size_type size) noexcept {
	auto const capacity = _memoryManager.capacity();
	auto const ofSessions = _memoryManager.size() - _lentSize - _idleSize + _reservedSize;
	if (ofSessions + size > capacity - capacity / ShareOfOthers || !makeRoom(size)) {
		return makeError(GenericError::NOMEM, "session");
	}

	_reservedSize += size;
	return apsio::Result<ReservedMemory>{types::okTag, in_place, size, weak_from_this()};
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
		auto const most = _memoryManager.capacity() - _memoryManager.capacity() / ShareOfOthers;
		auto const taken = _lentSize + _reservedSize;
		if (_lentCount > 0 && (taken > most || most - taken < rounded)) {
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
	postWithin(*_deliveryStorage, _iocontext, [storage = _deliveryStorage, weakPool = weak_from_this()]() {
		if (auto const pool = weakPool.lock()) {
			pool->_isDeliveryPosted = false;
			pool->deliver();
		}
	});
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
