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
 * libapsio: buffers for large messages, lent to the sessions that work on one.
 *	@file		src/buffers.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_BUFFERS_HPP
#define APSIO_SRC_BUFFERS_HPP

#include "apsio/server.hpp"
#include "handlerStorage.hpp"
#include "waitQueue.hpp"

#include <solace/memoryManager.hpp>
#include <solace/memoryResource.hpp>

#include <asio/io_context.hpp>

#include <array>
#include <bit>
#include <memory>


namespace apsio {
namespace impl {

struct BufferPool;

/// A buffer that goes back to its pool when it is destroyed. If the pool is gone by then, the memory is freed.
struct LentBuffer {
	LentBuffer() noexcept = default;
	LentBuffer(Solace::MemoryResource&& memory, std::weak_ptr<BufferPool> pool) noexcept;
	~LentBuffer();

	LentBuffer(LentBuffer&& rhs) noexcept = default;
	LentBuffer& operator= (LentBuffer&& rhs) noexcept;

	LentBuffer(LentBuffer const&) = delete;
	LentBuffer& operator= (LentBuffer const&) = delete;

	bool empty() const noexcept { return _memory.empty(); }

	Solace::MutableMemoryView view() noexcept { return _memory.view(); }

	/// Return the memory now, if there is any.
	void giveBack() noexcept;

private:
	Solace::MemoryResource		_memory{};
	std::weak_ptr<BufferPool>	_pool{};
};


/// Counts memory of a session that others allocate, such as OpenSSL, for as long as this object exists.
struct ReservedMemory {
	using size_type = Solace::MemoryManager::size_type;

	ReservedMemory() noexcept = default;
	ReservedMemory(size_type size, std::weak_ptr<BufferPool> pool) noexcept;
	~ReservedMemory();

	ReservedMemory(ReservedMemory&& rhs) noexcept;
	ReservedMemory& operator= (ReservedMemory&& rhs) noexcept;

	ReservedMemory(ReservedMemory const&) = delete;
	ReservedMemory& operator= (ReservedMemory const&) = delete;

private:
	size_type					_size{0};
	std::weak_ptr<BufferPool>	_pool{};
};


/**
 * Lends buffers for large messages to the sessions of a server. A session has one only while it works on such a message,
 * so the memory depends on the work in progress, not on the number of clients.
 *
 * Without memory, sessions wait in line. As each waits for one buffer at a time, one that wants many does not keep the
 * others from getting theirs. It is used by the thread of the server only.
 */
struct BufferPool : public std::enable_shared_from_this<BufferPool> {
	using size_type = Solace::MemoryManager::size_type;

	/**
	 * A session waiting for a buffer. The pool keeps it alive until delivery or pool destruction. It has a place in the
	 * queue of its own, so that to wait takes no memory and can not fail.
	 */
	struct Receiver {
		virtual void onBuffer(Result<LentBuffer>&& result) = 0;

	protected:
		virtual ~Receiver() = default;

	private:
		friend struct BufferPool;
		friend struct WaitQueue<Receiver>;

		std::shared_ptr<Receiver>	_nextWaiting{};
		size_type					_sizeWanted{0};
		bool						_isWaiting{false};
	};

	/// Most memory kept for further messages. To get it from the system each time takes longer than to fill it.
	static constexpr size_type MaxIdleSize = 32 * 1024 * 1024;

	/// Sizes are multiples of this, so that a buffer fits more than one message.
	static constexpr size_type SizeStep = 64 * 1024;

	/// Maximum number of idle buffers that can ever fit in MaxIdleSize.
	static constexpr size_t MaxIdleBuffers = MaxIdleSize / SizeStep;
	static_assert(std::has_single_bit(MaxIdleBuffers), "MaxIdleBuffers must be a power of two");

	BufferPool(asio::io_context& iocontext, Solace::MemoryManager& memoryManager);
	~BufferPool() = default;

	BufferPool(BufferPool const&) = delete;
	BufferPool& operator= (BufferPool const&) = delete;

	/**
	 * Get a buffer, now or later.
	 * @param size Number of bytes needed. The buffer can be larger.
	 * @param receiver Called at once if there is memory and nobody else waits for some. Otherwise it is called when
	 * others have given back enough, or with an error if nobody has any and there still is too little. It must not wait
	 * for another buffer already.
	 */
	void take(size_type size, std::shared_ptr<Receiver> receiver);

	/// Allocate memory for something else than a large message. What is kept here is freed if it is needed for that.
	Result<Solace::MemoryResource>
	allocate(size_type size) noexcept;

	/**
	 * Count memory of a new session that is not allocated here. Without this, the limit of the memory manager would mean
	 * little: a TLS session takes several times as much as its buffers do. The session has got its buffers already.
	 * @return An error if sessions would take so much that too little is left for large messages.
	 */
	Result<ReservedMemory>
	reserve(size_type size) noexcept;

	/// Memory that is counted, but not allocated here.
	size_type reservedSize() const noexcept { return _reservedSize; }

	/// Memory that is kept for further messages.
	size_type idleSize() const noexcept { return _idleSize; }

	/// Number of buffers that are in use.
	size_t lentCount() const noexcept { return _lentCount; }

	/// Number of sessions that wait for a buffer. @see LevelCounter::take
	Level takeWaiting() noexcept { return _waiting.takeSize(); }

private:
	friend struct LentBuffer;
	friend struct ReservedMemory;

	/// Part of the memory that is left to the others: to sessions by large messages, and the other way around.
	static constexpr size_type ShareOfOthers = 8;

	/// Free what is kept until there is room for something.
	bool makeRoom(size_type size) noexcept;

	Result<LentBuffer>
	tryTake(size_type size);

	void giveBack(Solace::MemoryResource&& memory) noexcept;

	/// Serve the first of those who wait, but not at once: whoever gives a buffer back is in the middle of something.
	void postDelivery() noexcept;

	/// Give the first of those who wait a buffer, if there is one now.
	void deliver();

	asio::io_context&										_iocontext;
	Solace::MemoryManager&									_memoryManager;
	/// Circular buffer of idle resources, oldest at _idleHead and newest at (_idleHead + _idleCount - 1).
	std::array<Solace::MemoryResource, MaxIdleBuffers>		_idle{};
	size_t													_idleHead{0};
	size_t													_idleCount{0};
	size_type												_idleSize{0};
	size_type												_lentSize{0};
	size_type												_reservedSize{0};
	size_t													_lentCount{0};
	WaitQueue<Receiver>										_waiting{};
	std::shared_ptr<HandlerStorage>							_deliveryStorage;  //!< The handler can outlive the pool
	bool													_isDeliveryPosted{false};
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_BUFFERS_HPP
