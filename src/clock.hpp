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
 * libapsio: time limits of very many sessions
 *	@file		src/clock.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_CLOCK_HPP
#define APSIO_SRC_CLOCK_HPP

#include "intrusiveList.hpp"

#include <solace/types.hpp>

#include <array>
#include <chrono>
#include <optional>


namespace apsio::impl {

/**
 * Finds what is due. It is a wheel: a list for each step of time. To set, move and drop an entry takes the same time for
 * any number of them, and no memory.
 *
 * An entry only says when to look at something. Whoever it belongs to knows the limit, and sets it again if that is
 * later. So a limit that moves away with every message costs nothing here.
 */
class Clock {
public:
	using Source	= std::chrono::steady_clock;
	using TimePoint = Source::time_point;

	/// Entries are found up to this much later than they are due, never earlier.
	static constexpr std::chrono::milliseconds Step{16};

	struct Entry : public ListHook<Clock> {
	private:
		friend class Clock;

		Solace::int64	_tick{0};
	};

	explicit Clock(TimePoint now) noexcept
		: _reached{tickOf(now)}
	{}

	/// Look at an entry when a time has come. It stays where it is if that is earlier: then it is found too early.
	void set(Entry& entry, TimePoint at) noexcept;

	static void drop(Entry& entry) noexcept { List::remove(entry); }

	/**
	 * Take all entries that are due out of the clock.
	 * @param onEntry Called with each. It can set, drop or destroy any entry.
	 */
	template <typename OnEntry>
	void
	expire(TimePoint now, OnEntry&& onEntry) {
		auto const from = _reached;
		auto const to = tickOf(now);
		if (to <= from) {
			return;
		}

		// Those that are set from here on belong to a later time, even if the wheel has come around to the same list
		_reached = to;
		auto due = List{};
		for (auto tick = (to - from > Size) ? to - Size + 1 : from + 1; tick <= to; ++tick) {
			due.take(_wheel[indexOf(tick)]);
		}
		while (auto* const entry = due.pop()) {
			onEntry(*entry);
		}
	}

	/// When to call expire next, or nothing if there are no entries.
	std::optional<TimePoint> next() noexcept;

private:
	using List = IntrusiveList<Entry, Clock>;

	/// Number of steps that are told apart: about a minute. Whatever is due later is looked at then, and set again.
	static constexpr Solace::int64 Size = 4096;
	static constexpr size_t WordBits = 64;

	static Solace::int64 tickOf(TimePoint time) noexcept { return time.time_since_epoch() / Step; }
	static size_t indexOf(Solace::int64 tick) noexcept { return static_cast<size_t>(tick) % Size; }

	Solace::int64									_reached;  //!< Entries up to this step were found
	std::array<List, Size>							_wheel{};
	std::array<Solace::uint64, Size / WordBits>		_isUsed{};  //!< A bit for each list. Those of empty ones can be set
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_CLOCK_HPP
