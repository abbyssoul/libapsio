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
#include <memory>
#include <new>  // std::bad_alloc
#include <stdexcept>  // std::length_error
#include <type_traits>


namespace apsio {
namespace impl {

/// Space for one operation of Asio, with its handler.
template <std::size_t Size>
struct ReservedStorage {
	alignas(std::max_align_t) std::byte bytes[Size];
};

/// Space for one handler that is posted to an IO context.
using HandlerStorage = ReservedStorage<256>;

/// Space for one operation on a socket. If it has several steps, these use it one after another.
using OperationStorage = ReservedStorage<512>;


/// Gives Asio reserved storage in place of memory from the heap.
template <typename T, std::size_t Size>
struct HandlerAllocator {
	using value_type = T;

	template <typename U>
	struct rebind {
		using other = HandlerAllocator<U, Size>;
	};

	explicit HandlerAllocator(ReservedStorage<Size>& memory) noexcept
		: storage{&memory} {}

	template <typename U>
	HandlerAllocator(HandlerAllocator<U, Size> const& other) noexcept  // NOLINT(runtime/explicit): allocators convert
		: storage{other.storage} {}

	T* allocate(std::size_t) noexcept {
		static_assert(sizeof(T) <= Size && alignof(T) <= alignof(ReservedStorage<Size>));

		return static_cast<T*>(static_cast<void*>(storage->bytes));
	}

	void deallocate(T*, std::size_t) noexcept {}

	template <typename U>
	bool operator== (HandlerAllocator<U, Size> const& other) const noexcept {
		return storage == other.storage;
	}

	ReservedStorage<Size>* storage;
};


/**
 * Have the operation that is begun with a handler use reserved storage, in all of its steps. If a step could fail for
 * lack of memory, Asio would destroy the handler without calling it, and throw out of the IO context.
 * @param storage Used by one operation at a time. It is free again when the handler is called, so that can begin the
 * next. The handler has to keep the storage alive. It can own the storage: Asio moves a handler out, and is done with
 * the storage, before it calls or destroys the handler.
 */
template <std::size_t Size, typename Handler>
auto
within(ReservedStorage<Size>& storage, Handler&& handler) noexcept {
	// Asio moves it at each step. Something const that is captured, such as a string, would be copied each time
	static_assert(std::is_nothrow_move_constructible_v<std::decay_t<Handler>>);
	static_assert(!std::is_lvalue_reference_v<Handler>, "move the handler");

	return asio::bind_allocator(HandlerAllocator<std::byte, Size>{storage}, Solace::fwd<Handler>(handler));
}


/// Post a handler without allocating, so that it can not fail for lack of memory. Any thread can do that. @see within
template <std::size_t Size, typename Handler>
void
postWithin(ReservedStorage<Size>& storage, asio::io_context& iocontext, Handler&& handler) noexcept {
	asio::post(iocontext, within(storage, Solace::fwd<Handler>(handler)));
}


/**
 * Do something that may need memory. Nothing on the server's thread may let these exceptions pass: they would leave the
 * IO context, and end the server for all clients. Other exceptions are contract violations, and are not hidden.
 * @return True if there was not enough. Then it may have been left half done.
 */
template <typename Step>
bool
runsOutOfMemory(Step&& step) {
	try {
		step();
	} catch (std::bad_alloc const&) {
		return true;
	} catch (std::length_error const&) {  // A size that no container can have
		return true;
	}

	return false;
}


/// A handler that keeps a session alive. If there is no memory for what it does, that ends the session, not the server.
template <typename SessionType, typename Handler>
auto
guarded(std::shared_ptr<SessionType> session, Handler&& handler) noexcept {
	static_assert(std::is_nothrow_move_constructible_v<std::decay_t<Handler>>);
	static_assert(!std::is_lvalue_reference_v<Handler>, "move the handler");

	return [session = Solace::mv(session), handler = Solace::fwd<Handler>(handler)](auto&&... results) mutable {
		if (runsOutOfMemory([&]() { handler(results...); })) {
			session->endWithoutMemory();
		}
	};
}

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_HANDLERSTORAGE_HPP
