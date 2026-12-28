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
 *	@file		src/clock.cpp
 ******************************************************************************/
#include "clock.hpp"

#include <algorithm>
#include <bit>


using namespace Solace;
using namespace apsio::impl;


void
Clock::set(Entry& entry, TimePoint at) noexcept {
	auto const isWhole = at.time_since_epoch() % Step == Source::duration::zero();
	auto const wanted = tickOf(at) + (isWhole ? 0 : 1);
	auto const tick = std::clamp(wanted, _reached + 1, _reached + Size - 1);
	if (entry.isLinked()) {
		if (entry._tick <= tick) {
			return;
		}
		List::remove(entry);
	}

	entry._tick = tick;
	auto const index = indexOf(tick);
	_wheel[index].push(entry);
	_isUsed[index / WordBits] |= uint64{1} << (index % WordBits);
}


std::optional<Clock::TimePoint>
Clock::next() noexcept {
	auto tick = _reached + 1;
	auto const end = _reached + Size;
	while (tick < end) {
		auto const index = indexOf(tick);
		auto& word = _isUsed[index / WordBits];
		auto const rest = word >> (index % WordBits);
		if (rest == 0) {  // None in the rest of this word
			tick += static_cast<int64>(WordBits - index % WordBits);
			continue;
		}

		tick += std::countr_zero(rest);
		auto const found = indexOf(tick);
		if (tick < end && !_wheel[found].empty()) {
			return TimePoint{std::chrono::duration_cast<Source::duration>(tick * Step)};
		}
		word &= ~(uint64{1} << (found % WordBits));
	}

	return std::nullopt;
}
