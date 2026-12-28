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
 * apsio Unit Test Suit
 *	@file test/test_clock.cpp
 *	@brief		Test suit for apsio::impl::Clock
 ******************************************************************************/
#include "clock.hpp"  // Class being tested.

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <deque>
#include <string>


using namespace apsio::impl;
using namespace std::chrono_literals;


namespace {

struct TestClock : public ::testing::Test {
	struct Entry final : Clock::Entry {
		explicit Entry(char id) noexcept
			: name{id} {}

		char	name;
	};

	Entry& add(char name, Clock::Source::duration after) {
		auto& entry = _entries.emplace_back(name);
		_clock.set(entry, _start + after);
		return entry;
	}

	/// Names of the entries that are found.
	std::string foundAt(Clock::Source::duration after) {
		std::string names;
		_clock.expire(_start + after, [&](Clock::Entry& entry) { names += static_cast<Entry&>(entry).name; });
		std::ranges::sort(names);  // In no order
		return names;
	}

	Clock::TimePoint	_start{Clock::Source::now()};
	Clock				_clock{_start};
	std::deque<Entry>	_entries;
};

}  // anonymous namespace


TEST_F(TestClock, findsWhatIsDue) {
	add('b', 200ms);
	add('a', 100ms);
	EXPECT_EQ("", foundAt(99ms));
	EXPECT_EQ("a", foundAt(100ms + 2 * Clock::Step));
	EXPECT_EQ("", foundAt(190ms));
	EXPECT_EQ("b", foundAt(5s));
	EXPECT_EQ("", foundAt(10s));
}

TEST_F(TestClock, findsAllAfterALongPause) {
	add('a', 1s);
	add('b', 30s);
	add('c', 59s);
	EXPECT_EQ("abc", foundAt(24h));
}

TEST_F(TestClock, whatIsFarAwayIsFoundTooEarly) {
	auto& entry = add('a', 1h);
	auto now = Clock::Source::duration{0};
	int found = 0;
	while (now < 1h) {  // Whoever it belongs to sets it again
		now += 1s;
		if (!foundAt(now).empty() && now < 1h) {
			++found;
			_clock.set(entry, _start + 1h);
		}
	}
	EXPECT_LT(10, found);
	EXPECT_GT(100, found);
	EXPECT_EQ("a", foundAt(1h + 1s));
}

TEST_F(TestClock, aLaterTimeDoesNotMoveIt) {
	auto& entry = add('a', 100ms);
	_clock.set(entry, _start + 10s);
	EXPECT_EQ("a", foundAt(200ms));
	_clock.set(entry, _start + 10s);
	EXPECT_EQ("", foundAt(9s));
	EXPECT_EQ("a", foundAt(11s));
}

TEST_F(TestClock, anEarlierTimeDoes) {
	auto& entry = add('a', 10s);
	_clock.set(entry, _start + 100ms);
	EXPECT_EQ("a", foundAt(200ms));
	EXPECT_EQ("", foundAt(11s));
}

TEST_F(TestClock, droppedOnesAreNotFound) {
	_clock.drop(add('a', 100ms));
	add('b', 100ms);
	{
		auto gone = Entry{'c'};
		_clock.set(gone, _start + 100ms);
	}
	EXPECT_EQ("b", foundAt(1s));
}

TEST_F(TestClock, anEntryCanDropOthers) {
	auto& first = add('a', 100ms);
	auto& second = add('b', 100ms);
	std::string names;
	_clock.expire(_start + 1s, [&](Clock::Entry& entry) {
		names += static_cast<Entry&>(entry).name;
		_clock.drop(second);
		_clock.set(first, _start + 2s);
	});
	EXPECT_EQ("a", names);
	EXPECT_EQ("a", foundAt(3s));
}

TEST_F(TestClock, whatIsPastIsFoundNext) {
	foundAt(1s);
	add('a', 500ms);
	EXPECT_EQ("a", foundAt(1s + 2 * Clock::Step));
}

TEST_F(TestClock, tellsWhenToLookNext) {
	EXPECT_FALSE(_clock.next());
	auto& entry = add('b', 10s);
	add('a', 500ms);
	auto const next = _clock.next();
	ASSERT_TRUE(next);
	EXPECT_LE(_start + 500ms, *next);
	EXPECT_GE(_start + 500ms + 2 * Clock::Step, *next);

	EXPECT_EQ("a", foundAt(*next - _start));
	ASSERT_TRUE(_clock.next());
	EXPECT_LE(_start + 10s, *_clock.next());
	_clock.drop(entry);
	EXPECT_FALSE(_clock.next());
}
