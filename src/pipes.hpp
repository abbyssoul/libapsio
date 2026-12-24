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
 * libapsio: pipes that carry the content of files to a socket without copying it. Linux only: elsewhere there are none.
 *	@file		src/pipes.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_PIPES_HPP
#define APSIO_SRC_PIPES_HPP

#include <solace/memoryView.hpp>
#include <solace/types.hpp>

#include <asio/error_code.hpp>

#include <memory>
#include <mutex>
#include <vector>


namespace apsio {
namespace impl {

struct PipePool;

/**
 * A pipe with data on its way from a file to a socket. It goes back to its pool only if it is empty: what is left in it
 * must not reach another client. It is used by one thread at a time.
 */
struct PipedData {
	struct Ends {
		int	read{-1};
		int	write{-1};
	};

	PipedData(Ends pipe, std::shared_ptr<PipePool> pool) noexcept;
	~PipedData();

	PipedData(PipedData const&) = delete;
	PipedData& operator= (PipedData const&) = delete;

	/// Descriptor to put data in. Whoever does that adds to the size.
	int input() const noexcept { return _ends.write; }

	/// Descriptor to take data out. Whoever does that subtracts from the size.
	int output() const noexcept { return _ends.read; }

	size_t	size{0};  //!< Number of bytes in the pipe
	bool	isBroken{false};  //!< Whether the size may be wrong, as an operation has failed

private:
	Ends						_ends;
	std::shared_ptr<PipePool>	_pool;
};


/**
 * A limited number of pipes, shared by the sessions of a server. Linux limits the size of all pipes of a user, so there
 * can be none left even if this is not at its limit. It can be used from any thread.
 */
struct PipePool : public std::enable_shared_from_this<PipePool> {
	/// Capacity of each pipe: the most that a process without privileges can have by default.
	static constexpr int Capacity = 1024 * 1024;
	/// Half of what a user without privileges can have by default.
	static constexpr size_t MaxPipes = 32;

	PipePool() = default;
	~PipePool();

	PipePool(PipePool const&) = delete;
	PipePool& operator= (PipePool const&) = delete;

	/// An empty pipe, or a null pointer if there is none. Then the data has to be copied.
	std::shared_ptr<PipedData>
	take() noexcept;

	/// Number of pipes that are not in use.
	size_t idleCount() const noexcept;

private:
	friend struct PipedData;

	void giveBack(PipedData::Ends pipe, bool isEmpty) noexcept;

	mutable std::mutex				_mutex;
	std::vector<PipedData::Ends>	_idle;
	size_t							_count{0};  //!< Pipes in use and idle ones
};


/// Sends a message whose middle part is in a pipe. It can stop at any byte when the socket takes no more, and continue.
struct PipedMessage {
	Solace::MemoryView	head;
	PipedData*			data{nullptr};
	Solace::MemoryView	tail;

	/// Most that is sent from the pipe in one go. If the kernel encrypts it, that takes time, and other clients wait.
	static constexpr size_t MaxAtOnce = 256 * 1024;

	/// Whether nothing is left to send.
	bool isSent() const noexcept { return head.empty() && (!data || data->size == 0) && tail.empty(); }

	/**
	 * Send as much as possible without waiting, up to a limit.
	 * @param socket A socket in non-blocking mode. Nothing else may be sent to it until the message is complete.
	 * @return Nothing if all was sent, or if it is time for others: then call this again, @see isSent. would_block if the
	 * socket takes no more, or an error.
	 */
	asio::error_code
	sendTo(int socket) noexcept;
};


/**
 * Keeps SIGPIPE from the calling thread, for functions that have no other way to not raise it: by default, it ends the
 * process when a peer has closed the connection.
 */
struct NoSigPipe {
	NoSigPipe() noexcept;
	~NoSigPipe();

	NoSigPipe(NoSigPipe const&) = delete;
	NoSigPipe& operator= (NoSigPipe const&) = delete;

private:
	bool	_isBlockedByThis{false};
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_PIPES_HPP
