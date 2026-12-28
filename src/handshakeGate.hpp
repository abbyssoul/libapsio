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
 * libapsio: limits how many handshakes of TLS go on at the same time
 *	@file		src/handshakeGate.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_HANDSHAKEGATE_HPP
#define APSIO_SRC_HANDSHAKEGATE_HPP

#include "buffers.hpp"
#include "clock.hpp"
#include "intrusiveList.hpp"
#include "socket.hpp"

#include <solace/types.hpp>

#include <algorithm>  // std::max, std::min
#include <chrono>
#include <optional>


namespace apsio::impl {

class HandshakeGate;
class ShardMember;


/// The place of one handshake. It is left when this is destroyed.
class HandshakePlace : public ListHook<HandshakeGate> {
public:
	HandshakePlace() noexcept = default;
	~HandshakePlace();

	HandshakePlace(HandshakePlace const&) = delete;
	HandshakePlace& operator= (HandshakePlace const&) = delete;

	/// Whether nobody has asked for it yet.
	bool isNew() const noexcept { return _state == State::New; }

	bool isWaiting() const noexcept { return _state == State::Waiting; }

	/// The handshake was successful. This does not leave the place.
	void finish() noexcept;

private:
	friend class HandshakeGate;

	enum class State : Solace::byte { New, Waiting, Taken, Lost };

	HandshakeGate*		_gate{nullptr};
	ShardMember*		_member{nullptr};
	NativeSocket		_socket{Socket::None};
	Clock::TimePoint	_since{};
	ReservedMemory		_memory{};
	State				_state{State::New};
};


/**
 * Anybody can begin a handshake, and OpenSSL takes about 70 KiB for each until it is done. So there is a limit, and the
 * memory is counted. Whoever finds no place waits. A client that does not go on with its handshake loses its place, if
 * somebody else wants it: otherwise a few clients that stay silent half way would lock everybody out.
 *
 * To wait takes no memory. This is used by the thread of the server only.
 */
class HandshakeGate {
public:
	using TimePoint = Clock::TimePoint;

	enum class Answer : Solace::byte {
		Go,
		Wait,	 //!< The member is called when it can go on. Until then, there is no use in looking at its socket
		TooLate	 //!< The place is lost, as the client took too long
	};

	/// What OpenSSL takes for a handshake at most.
	static constexpr BufferPool::size_type MemoryOfOne = 72 * 1024;

	/// Part of the memory that all of them can take. That is the limit: 910 at the same time with 1 GiB.
	static constexpr BufferPool::size_type ShareOfMemory = 16;

	/// Whoever has begun longer ago can lose its place, if nothing of its client has arrived.
	static constexpr std::chrono::milliseconds MaxTime{3000};

	/// The same while there is a crowd. A handshake needs one more round trip, so few clients take that long.
	static constexpr std::chrono::milliseconds MaxTimeInCrowd{1000};

	/// The time in a crowd gets shorter with each client that loses its place, and longer with each that finishes. So
	/// it stays long when many honest clients come at once, and gets short when others stay silent on purpose. Those can
	/// not pretend, as nobody finishes without a certificate. It is balanced when a quarter does not finish.
	static constexpr std::chrono::milliseconds TimeForFinished{5};
	static constexpr std::chrono::milliseconds TimeForLost{15};

	/// It never gets shorter than this. With more places it is a millisecond for each: then a thousand can begin in each
	/// second, and the processor is the limit, as without a gate.
	static constexpr std::chrono::milliseconds MinTime{250};

	/// After this, that is not looked at: a client can send its handshake byte by byte.
	static constexpr std::chrono::seconds MaxTimeOfAnybody{10};

	/// Most that get a place in one turn. Each then takes the time of a handshake.
	static constexpr size_t MaxInTurn = 8;

	/// How often to look for places that can be taken away, and for memory, while somebody waits.
	static constexpr std::chrono::milliseconds PollInterval{50};

	/// So many who wait are a crowd, or as many as there are places if those are fewer.
	static constexpr size_t Crowd = 16;

	/// With so many, listeners should not accept more: those who stay in the queue of the kernel lose no time. This has to
	/// be much larger than a crowd, or each pause of a listener would end it.
	static constexpr size_t MaxWaiting = 256;

	/// @param buffers Count the memory.
	explicit HandshakeGate(BufferPool& buffers) noexcept;
	~HandshakeGate();

	HandshakeGate(HandshakeGate const&) = delete;
	HandshakeGate& operator= (HandshakeGate const&) = delete;

	/// Ask whether a handshake can go on, before anything is received. @param member Who has the place.
	Answer ask(HandshakePlace& place, ShardMember& member, NativeSocket socket, TimePoint now) noexcept;

	/// Give places to those who wait.
	/// @param onChange Called with each member that has to ask again: it has got a place, or has lost it.
	template <typename OnChange>
	void
	deliver(TimePoint now, OnChange&& onChange) noexcept {
		_isPlaceFree = false;
		for (size_t i = 0; !_waiting.empty(); ++i) {
			if (i == MaxInTurn) {
				_isPlaceFree = true;  // Maybe. That is found in the next turn
				return;
			}
			if (!canBegin()) {
				auto* const late = findLate(now);
				if (!late) {
					return;
				}
				lose(*late);
				_timeInCrowd = std::max(_timeInCrowd - TimeForLost, _leastTime);
				onChange(*late->_member);
				if (!canBegin()) {
					return;
				}
			}

			auto& next = *_waiting.pop();
			_waitingCount -= 1;
			begin(next, now);
			onChange(*next._member);
		}
	}

	/// Whether to call deliver at once.
	bool isPlaceFree() const noexcept { return _isPlaceFree && !_waiting.empty(); }

	/// When to call deliver next even if nobody leaves. Nothing if nobody waits.
	std::optional<TimePoint> nextLook(TimePoint now) const noexcept;

	/// Whether so many wait that listeners should not accept more.
	bool isFull() const noexcept { return _waitingCount >= MaxWaiting; }

	std::chrono::milliseconds timeInCrowd() const noexcept { return _timeInCrowd; }

	size_t maxPlaces() const noexcept { return _maxPlaces; }
	size_t takenCount() const noexcept { return _takenCount; }
	size_t waitingCount() const noexcept { return _waitingCount; }

private:
	friend class HandshakePlace;

	using List = IntrusiveList<HandshakePlace, HandshakeGate>;

	/// Whether there is a place. The memory for it is in _nextMemory then.
	bool canBegin() noexcept;
	void begin(HandshakePlace& place, TimePoint now) noexcept;

	/// The one that has begun first, of those that wait for their client for too long.
	HandshakePlace* findLate(TimePoint now) noexcept;

	/// Take the place away.
	void lose(HandshakePlace& place) noexcept;
	void leave(HandshakePlace& place) noexcept;

	BufferPool&		_buffers;
	size_t			_maxPlaces;
	size_t			_crowd;
	List			_taken{};  //!< In the order in which they have begun
	List			_waiting{};
	size_t			_takenCount{0};
	size_t			_waitingCount{0};
	ReservedMemory	_nextMemory{};
	bool			_isPlaceFree{false};

	std::chrono::milliseconds	_leastTime;
	std::chrono::milliseconds	_timeInCrowd{MaxTimeInCrowd};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_HANDSHAKEGATE_HPP
