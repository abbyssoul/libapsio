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
 * libapsio: counts what a server is busy with.
 *	@file		src/levels.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_LEVELS_HPP
#define APSIO_SRC_LEVELS_HPP

#include "apsio/metrics.hpp"

#include <algorithm>  // std::max
#include <chrono>


namespace apsio::impl {

/// Counts how many there are of something, and how many there were at most. Used by the thread of the server only.
struct LevelCounter {
	void add() noexcept {
		_level.now += 1;
		_level.peak = std::max(_level.peak, _level.now);
	}

	void remove() noexcept { _level.now -= 1; }

	/// Get both, and begin to look for a new peak.
	Level take() noexcept {
		auto const level = _level;
		_level.peak		 = _level.now;
		return level;
	}

private:
	Level _level{};
};


/// What the sessions of a server do. They can outlive it, so they share this.
struct Levels {
	size_t		 sessions{0};
	LevelCounter fileWork{};
	LevelCounter sendWork{};
	LevelCounter parked{};
};


/// When a request got how far. The clock is only looked at if somebody wants to know.
struct RequestTiming {
	using Clock = std::chrono::steady_clock;

	bool			  isMeasured{false};
	Solace::byte	  type{};
	bool			  usedThread{false};
	Clock::duration	  memoryWait{};
	Clock::duration	  receiving{};
	Clock::time_point arrived{};
	Clock::time_point handedOver{};	 //!< To the threads for files
	Clock::time_point begun{};		 //!< By one of them, which sets this and the next
	Clock::time_point done{};
	Clock::time_point ready{};  //!< To be sent
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_LEVELS_HPP
