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
 * libapsio: memory for handlers that Asio has to call even if the system has no memory left.
 *	@file		src/handlerStorage.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_HANDLERSTORAGE_HPP
#define APSIO_SRC_HANDLERSTORAGE_HPP

#include <solace/utils.hpp>

#include <asio/bind_allocator.hpp>
#include <asio/io_context.hpp>
#include <asio/post.hpp>

#include <cstddef>


namespace apsio {
namespace impl {

/// Space for one handler that is posted to an IO context.
struct HandlerStorage {
	alignas(std::max_align_t) std::byte bytes[256];
};


/// Gives Asio a HandlerStorage in place of memory from the heap.
template <typename T>
struct HandlerAllocator {
	using value_type = T;

	explicit HandlerAllocator(HandlerStorage& memory) noexcept
		: storage{&memory} {}

	template <typename U>
	HandlerAllocator(HandlerAllocator<U> const& other) noexcept  // NOLINT(runtime/explicit): allocators convert
		: storage{other.storage} {}

	T* allocate(std::size_t) noexcept {
		static_assert(sizeof(T) <= sizeof(HandlerStorage) && alignof(T) <= alignof(HandlerStorage));

		return static_cast<T*>(static_cast<void*>(storage->bytes));
	}

	void deallocate(T*, std::size_t) noexcept {}

	template <typename U>
	bool operator== (HandlerAllocator<U> const& other) const noexcept {
		return storage == other.storage;
	}

	HandlerStorage* storage;
};


/**
 * Post a handler without allocating, so that it can not fail for lack of memory. Any thread can do that.
 * @param storage Used by one handler at a time. It is free again when the handler is called, so that can post the next.
 * @param handler Has to keep the storage alive. It can own the storage: Asio moves a handler out, and is done with the
 * storage, before it calls or destroys the handler.
 */
template <typename Handler>
void
postWithin(HandlerStorage& storage, asio::io_context& iocontext, Handler&& handler) noexcept {
	asio::post(iocontext, asio::bind_allocator(HandlerAllocator<std::byte>{storage}, Solace::fwd<Handler>(handler)));
}

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_HANDLERSTORAGE_HPP
