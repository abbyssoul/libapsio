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
 * libapsio: operations on a socket that try first, and wait only if they have to.
 *	@file		src/whenReady.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_WHENREADY_HPP
#define APSIO_SRC_WHENREADY_HPP

#include <solace/utils.hpp>

#include <asio/associated_allocator.hpp>
#include <asio/bind_allocator.hpp>
#include <asio/buffer.hpp>
#include <asio/error_code.hpp>
#include <asio/io_context.hpp>
#include <asio/post.hpp>
#include <asio/socket_base.hpp>

#include <cstddef>


namespace apsio {
namespace impl {

/// What an operation needs before it can go on.
enum class Next { Done, Readable, Writable };


/// Wait until an operation can go on, and as often as it needs that. @see beginWhenReady
template <typename Socket, typename Operation, typename Handler>
void
waitUntilReady(Socket& socket, Next next, Operation operation, Handler&& handler) {
	auto const event = (next == Next::Readable) ? asio::socket_base::wait_read : asio::socket_base::wait_write;
	auto const allocator = asio::get_associated_allocator(handler);
	auto goOn = [&socket, operation, handler = Solace::fwd<Handler>(handler)](asio::error_code ec) mutable {
		size_t size = 0;
		auto const then = ec ? Next::Done : operation(size, ec);
		if (then != Next::Done) {
			waitUntilReady(socket, then, operation, Solace::mv(handler));
		} else {
			handler(ec, size);
		}
	};
	socket.async_wait(event, asio::bind_allocator(allocator, Solace::mv(goOn)));
}


/**
 * Begin an operation. Its handler is not called from here, as with every operation of Asio. All steps use the allocator
 * of the handler, @see within.
 * @param socket Has to stay where it is until the handler was called.
 * @param operation Does what is possible without waiting: `Next (size_t& size, asio::error_code& ec) noexcept`. Unless
 * it is done, it is called again when the socket is ready.
 * @param handler Gets the error and the size.
 */
template <typename Socket, typename Operation, typename Handler>
void
beginWhenReady(Socket& socket, Operation operation, Handler&& handler) {
	size_t size = 0;
	asio::error_code ec;
	auto const next = operation(size, ec);
	if (next != Next::Done) {
		waitUntilReady(socket, next, operation, Solace::fwd<Handler>(handler));
		return;
	}

	// The executor of a socket can stand for any other, and does not use the allocator
	auto& iocontext = static_cast<asio::io_context&>(socket.get_executor().context());
	auto const allocator = asio::get_associated_allocator(handler);
	auto complete = [handler = Solace::fwd<Handler>(handler), ec, size]() mutable { handler(ec, size); };
	asio::post(iocontext, asio::bind_allocator(allocator, Solace::mv(complete)));
}


/// The first of some buffers that is not empty, or an empty one.
template <typename Buffer, typename Buffers>
Buffer
firstOf(Buffers const& buffers) {
	for (auto it = asio::buffer_sequence_begin(buffers); it != asio::buffer_sequence_end(buffers); ++it) {
		auto const buffer = Buffer{*it};
		if (buffer.size() > 0) {
			return buffer;
		}
	}
	return {};
}

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_WHENREADY_HPP
