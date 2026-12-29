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
 * libapsio: finds clients that are gone without a word
 *	@file		src/keepAlive.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_KEEPALIVE_HPP
#define APSIO_SRC_KEEPALIVE_HPP

#include "socket.hpp"

#include <solace/types.hpp>

#include <algorithm>
#include <chrono>


namespace apsio::impl {

/**
 * The system asks a silent client whether it is still there: it sends a probe (keepalive), and ends the connection if
 * several in a row are not answered. But its timers for a minute are only exact to 4 s. So all clients that connected or
 * fell silent within 4 s get their probes at the same moment. Thousands of them do not fit into a queue of the network,
 * nor do the next ones, and the system then ended connections of healthy clients.
 *
 * On Linux, the server therefore says when a probe is sent. The system still sends it, counts those that were not
 * answered, and repeats them. It also sends them itself if the server does not come to it.
 */
#if defined(__linux__)
constexpr bool AsksByItself = true;
#else
constexpr bool AsksByItself = false;
#endif

/// Seconds without traffic until the system asks by itself, between questions, and their number.
constexpr int KeepAliveIdle = AsksByItself ? 80 : 60;
constexpr int KeepAliveInterval = 10;
constexpr int KeepAliveCount = 6;

/// Seconds of silence after which the system asks at once when it is a client's turn. @see ProbeSchedule::Lag
constexpr int KeepAliveIdleInTurn = 10;

/// Have the system find out whether a remote client is still there when it is silent.
void enableKeepAlive(NativeSocket connection) noexcept;

/**
 * Change how long a client has to be silent. The system applies that to the silence so far: if it was longer, it sends
 * a probe at once.
 */
void setKeepAliveIdle(NativeSocket connection, int seconds) noexcept;


/**
 * Spreads probes evenly. Each slot of the shard has its turn at a fixed time in each period, which depends on nothing but
 * its number. So this takes no memory for each client, however many there are, and the moment when they connected does
 * not matter.
 *
 * A turn begins and ends: in between, the limit of the system is low.
 */
class ProbeSchedule {
public:
	using Clock		= std::chrono::steady_clock;
	using TimePoint = Clock::time_point;

	/// Slots come in chunks. Chunks whose numbers differ by a multiple of Columns have their turns together.
	static constexpr size_t ChunkSize = 1024;
	static constexpr size_t Columns = 64;

	static constexpr std::chrono::milliseconds Step{1};
	static constexpr std::chrono::milliseconds Period{ChunkSize * Columns};

	/// From the begin of a turn to its end. The probe has to be sent before, and none after the answer.
	static constexpr std::chrono::milliseconds Lag{5000};

	/// Shortest time between two calls of advance.
	static constexpr std::chrono::milliseconds MinPause{16};

	explicit ProbeSchedule(TimePoint now) noexcept
		: _reached{now}
	{}

	/// When to call advance next. It is called rarely if there are few slots.
	TimePoint next(size_t chunkCount) const noexcept { return _reached + pauseFor(chunkCount); }

	/**
	 * Go on to the present. After a delay, all turns are later: to catch up would send many probes at once.
	 * @param onTurn Called with the number of a slot, and whether its turn begins.
	 */
	template <typename OnTurn>
	void
	advance(TimePoint now, size_t chunkCount, OnTurn&& onTurn) {
		auto const pause = pauseFor(chunkCount);
		if (now < _reached + pause) {
			return;
		}

		auto passed = std::chrono::duration_cast<std::chrono::milliseconds>(now - _reached);
		if (passed > std::min(2 * pause, Lag)) {  // Else a turn could begin and end at once
			passed = pause;
			_reached = now;
		} else {
			_reached += passed;
		}

		auto const steps = static_cast<size_t>(passed / Step);
		for (size_t i = 0; i < steps; ++i) {
			forSlotsAt(_position, chunkCount, [&](size_t slot) { onTurn(slot, true); });
			forSlotsAt((_position + StepCount - Lag / Step) % StepCount, chunkCount,
					   [&](size_t slot) { onTurn(slot, false); });
			_position = (_position + 1) % StepCount;
		}
	}

private:
	static constexpr size_t StepCount = ChunkSize * Columns;

	/// As long as it takes for 64 turns, or a little more.
	static constexpr std::chrono::milliseconds
	pauseFor(size_t chunkCount) noexcept {
		auto const steps = Columns * 64 / std::max<size_t>(chunkCount, 1);  // One of ChunkSize slots in each Columns steps
		return std::max(std::chrono::milliseconds{static_cast<Solace::int64>(steps)}, MinPause);
	}

	template <typename OnSlot>
	static void
	forSlotsAt(size_t position, size_t chunkCount, OnSlot&& onSlot) {
		for (auto chunk = position % Columns; chunk < chunkCount; chunk += Columns) {
			onSlot(chunk * ChunkSize + position / Columns);
		}
	}

	TimePoint	_reached;
	size_t		_position{0};
};

static_assert(!AsksByItself || ProbeSchedule::Period + std::chrono::seconds{10} < std::chrono::seconds{KeepAliveIdle},
			  "the system asks by itself only if the server is late");
static_assert(ProbeSchedule::Lag < std::chrono::seconds{KeepAliveIdleInTurn}, "or it would ask twice");

}  // namespace apsio::impl
#endif  // APSIO_SRC_KEEPALIVE_HPP
