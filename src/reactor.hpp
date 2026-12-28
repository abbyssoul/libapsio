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
 * libapsio: waits for very many sockets at once
 *	@file		src/reactor.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_REACTOR_HPP
#define APSIO_SRC_REACTOR_HPP

#include "handlerStorage.hpp"
#include "intrusiveList.hpp"
#include "socket.hpp"

#include "apsio/types.hpp"

#include <solace/types.hpp>

#include <asio/executor_work_guard.hpp>
#include <asio/generic/seq_packet_protocol.hpp>
#include <asio/io_context.hpp>
#if defined(__linux__)
#include <sys/epoll.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <span>
#include <unordered_map>


namespace apsio::impl {

/// What an event is about. The kernel keeps only this, never a pointer.
struct Handle {
	enum class Kind : Solace::byte {
		Member,  //!< The socket of a member of the shard
		Gateway,  //!< The Unix socket between a gateway and the server of a user, at either end
		Wakeup	  //!< Of the Reactor itself. It is never reported
	};

	static constexpr Solace::uint32 GenerationMask = 0xFFFFFF;

	/// As one number, for the kernel.
	constexpr Solace::uint64 pack() const noexcept {
		return (static_cast<Solace::uint64>(kind) << 56) | (static_cast<Solace::uint64>(generation & GenerationMask) << 32)
			| slot;
	}

	static constexpr Handle unpack(Solace::uint64 number) noexcept {
		return {static_cast<Kind>(number >> 56), static_cast<Solace::uint32>(number >> 32) & GenerationMask,
				static_cast<Solace::uint32>(number)};
	}

	constexpr bool operator== (Handle const&) const noexcept = default;

	Kind			kind{Kind::Member};
	Solace::uint32	generation{0};  //!< 24 bits. A slot that is used again has another one
	Solace::uint32	slot{0};
};


/// What to wait for. A hang-up or an error is always reported, wanted or not.
struct Interest {
	constexpr bool operator== (Interest const&) const noexcept = default;

	bool	read{false};
	bool	write{false};
};


struct Event {
	Handle	handle{};
	bool	isReadable{false};
	bool	isWritable{false};
	bool	isHungUp{false};  //!< Both directions have ended, or there is an error. There can still be data to receive
};


#if defined(__linux__)

/**
 * Waits with epoll. An event is repeated as long as there is something to do, so nothing is lost if it is left for later.
 * One thread uses it, but for wake.
 */
class EpollReactor {
public:
	/// Most events that are reported at once.
	static constexpr size_t MaxEvents = 128;

	[[nodiscard]]
	static Result<std::unique_ptr<EpollReactor>> make() noexcept;

	~EpollReactor();

	EpollReactor(EpollReactor const&) = delete;
	EpollReactor& operator= (EpollReactor const&) = delete;

	/// @return An error if the system has no memory, or the user may not watch more descriptors.
	asio::error_code add(NativeSocket socket, Handle handle, Interest interest) noexcept;

	asio::error_code change(NativeSocket socket, Handle handle, Interest interest) noexcept;

	/// Has to be called before the socket is closed or given away: epoll goes on watching the connection, not the number.
	void remove(NativeSocket socket) noexcept;

	/**
	 * Wait until there are events, and return them. It can also return none.
	 * @param limit Longest time to wait. Zero stands for not at all, and less for no limit.
	 * @return A view that is valid until the next call.
	 */
	std::span<Event const> wait(std::chrono::milliseconds limit) noexcept;

	/// Have wait return, or the next call of it if nobody waits now. Any thread can do that.
	void wake() noexcept;

private:
	EpollReactor(int descriptor, int wakeup) noexcept
		: _descriptor{descriptor}
		, _wakeup{wakeup}
	{}

	asio::error_code control(int operation, NativeSocket socket, Handle handle, Interest interest) noexcept;

	int const							_descriptor;
	int const							_wakeup;  //!< Can be read when somebody has called wake
	std::array<epoll_event, MaxEvents>	_found;
	std::array<Event, MaxEvents>		_events{};
};

#endif  // __linux__


/**
 * The same with Asio, for systems without epoll. It takes more memory and time for each socket. Tests use it on Linux too,
 * as a second opinion.
 */
class AsioReactor {
public:
	static constexpr size_t MaxEvents = 128;

	[[nodiscard]]
	static Result<std::unique_ptr<AsioReactor>> make() noexcept;

	~AsioReactor();

	AsioReactor(AsioReactor const&) = delete;
	AsioReactor& operator= (AsioReactor const&) = delete;

	asio::error_code add(NativeSocket socket, Handle handle, Interest interest) noexcept;
	asio::error_code change(NativeSocket socket, Handle handle, Interest interest) noexcept;
	void remove(NativeSocket socket) noexcept;
	std::span<Event const> wait(std::chrono::milliseconds limit) noexcept;
	void wake() noexcept;

private:
	struct Idle;   //!< Tag of the list of those that nothing waits for
	struct Ready;  //!< Tag of the list of those that have an event

	struct Watched : public ListHook<Idle>, public ListHook<Ready>, public std::enable_shared_from_this<Watched> {
		explicit Watched(asio::io_context& iocontext, AsioReactor& owner)
			: socket{iocontext}
			, reactor{&owner}
		{}

		/// Begin to wait for what is wanted, unless that is done already.
		void wait();

		void onReady(bool& isWaiting, bool& isReady, asio::error_code const& ec) noexcept;

		/// Not as a stream, though it is one: on Windows, Asio would then wait with a receive of no bytes, and a socket
		/// that was removed meanwhile could not be added again.
		asio::generic::seq_packet_protocol::socket	socket;
		AsioReactor*							reactor;  //!< Or nullptr, once it was removed
		Event									event{};  //!< What has happened, and was not reported
		Interest								interest{};
		bool									isWaitingToRead{false};
		bool									isWaitingToWrite{false};
		OperationStorage						readStorage;
		OperationStorage						writeStorage;
	};

	/// How long to do something else if there is no memory to wait for a socket.
	static constexpr std::chrono::milliseconds RetryDelay{10};

	AsioReactor() = default;

	/// Begin to wait for all sockets. @return False if there is no memory for that.
	bool arm() noexcept;

	std::span<Event const> takeReady() noexcept;

	HandlerStorage												_wakeupStorage;
	std::atomic<bool>											_isWoken{false};  //!< And the storage is used
	asio::io_context											_iocontext{};
	/// It has to wait even if there are no sockets.
	asio::executor_work_guard<asio::io_context::executor_type>	_work{_iocontext.get_executor()};
	std::unordered_map<NativeSocket, std::shared_ptr<Watched>>	_watched;
	IntrusiveList<Watched, Idle>								_idle;
	IntrusiveList<Watched, Ready>								_ready;
	std::array<Event, MaxEvents>								_events{};
};


#if defined(__linux__) && !defined(APSIO_ASIO_REACTOR)
using Reactor = EpollReactor;
#else
using Reactor = AsioReactor;
#endif

}  // namespace apsio::impl
#endif  // APSIO_SRC_REACTOR_HPP
