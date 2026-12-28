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
 * libapsio Unit Test Suite
 *	@file		test/test_buffers.cpp
 ******************************************************************************/
#include "buffers.hpp"  // Class being tested

#include <gtest/gtest.h>

#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace {

constexpr BufferPool::size_type Step = BufferPool::SizeStep;

struct TestBuffers : public ::testing::Test, public TurnHost::Runner {
	struct Request final : BufferPool::Receiver {
		Request(TestBuffers& test, char name) noexcept
			: _test{test}
			, _name{name} {}

		void onBuffer(apsio::Result<LentBuffer>&& result) override {
			_test.events += _name;
			if (result) {
				_test.buffers.push_back(result.moveResult());
			} else {
				_test.events += '!';
			}
		}

		void onRoom() noexcept override { _test.events += _name; }

		TestBuffers& _test;
		char		 _name;
	};

	TestBuffers() { _host.setRunner(this); }

	/// Ask for a buffer. What comes of it is added to 'events'.
	void take(BufferPool::size_type size, char name) { _pool->take(size, requests.emplace_back(*this, name)); }

	void onTurn() override {
		if (_pool) {
			_pool->deliver();
		}
	}

	MemoryManager				memory{16 * Step};  // 14 of them can be lent
	asio::io_context			iocontext;
	TurnHost					_host{iocontext};
	std::shared_ptr<BufferPool>	_pool{std::make_shared<BufferPool>(_host, memory)};
	std::deque<Request>			requests;  //!< They leave the line when they are destroyed
	std::vector<LentBuffer>		buffers;
	std::string					events;
};

}  // anonymous namespace


TEST_F(TestBuffers, roomIsWaitedFor) {
	EXPECT_TRUE(_pool->hasRoom());
	auto small = memory.allocate(15 * Step + 1);
	ASSERT_TRUE(small.isOk());
	EXPECT_FALSE(_pool->hasRoom());
	for (auto const name : {'a', 'b', 'c'}) {
		_pool->waitForRoom(requests.emplace_back(*this, name));
	}
	_pool->leave(requests[1]);
	_pool->deliver();
	EXPECT_EQ("", events);
	EXPECT_FALSE(_pool->isRoomWanted());
	EXPECT_EQ(2U, _pool->takeWaiting().now);

	small = memory.allocate(Step);
	EXPECT_TRUE(_pool->isRoomWanted());
	_pool->deliver();
	EXPECT_EQ("ac", events);
	EXPECT_FALSE(_pool->isRoomWanted());
	EXPECT_EQ(0U, _pool->takeWaiting().now);
}


TEST_F(TestBuffers, areUsedAgain) {
	take(Step + 1, 'a');
	ASSERT_EQ("a", events);  // At once
	EXPECT_LE(Step + 1, buffers[0].view().size());
	EXPECT_EQ(1U, _pool->lentCount());
	auto const* const address = buffers[0].view().dataAddress();

	buffers.clear();
	EXPECT_EQ(0U, _pool->lentCount());
	EXPECT_EQ(2 * Step, _pool->idleSize());

	take(2 * Step, 'b');
	EXPECT_EQ(address, buffers[0].view().dataAddress());
	EXPECT_EQ(0U, _pool->idleSize());
}

TEST_F(TestBuffers, smallMessagesDoNotTakeLargeOnes) {
	take(8 * Step, 'a');
	buffers.clear();
	take(1, 'b');
	EXPECT_EQ(Step, buffers[0].view().size());
	EXPECT_EQ(8 * Step, _pool->idleSize());
}

TEST_F(TestBuffers, areGivenInTheOrderOfRequests) {
	take(8 * Step, 'a');
	take(8 * Step, 'b');
	take(1, 'c');  // There would be memory for it, but others came first
	take(8 * Step, 'd');
	iocontext.poll();
	EXPECT_EQ("a", events);

	buffers.clear();
	EXPECT_EQ("a", events);  // Not in the middle of that
	iocontext.restart();
	iocontext.poll();
	EXPECT_EQ("abc", events);

	buffers.clear();
	iocontext.restart();
	iocontext.poll();
	EXPECT_EQ("abcd", events);
}

TEST_F(TestBuffers, whoAsksLaterDoesNotOvertake) {
	take(14 * Step, 'a');
	take(Step, 'b');
	buffers.clear();
	take(Step, 'c');  // Before the first one is served
	EXPECT_EQ("a", events);
	iocontext.poll();
	EXPECT_EQ("abc", events);
}

TEST_F(TestBuffers, aReceiverWaitsForOneAtATime) {
	auto receiver = Request{*this, 'b'};
	take(14 * Step, 'a');
	_pool->take(Step, receiver);
	EXPECT_ANY_THROW(_pool->take(Step, receiver));

	buffers.clear();
	iocontext.poll();
	EXPECT_EQ("ab", events);
	_pool->take(Step, receiver);  // Its turn is over, so it can ask again
	EXPECT_EQ("abb", events);
}

TEST_F(TestBuffers, aReceiverCanWaitAgainWhenItIsCalled) {
	struct Again final : BufferPool::Receiver {
		explicit Again(TestBuffers& test) noexcept
			: _test{test} {}

		void onBuffer(apsio::Result<LentBuffer>&& result) override {
			_test.events += 'x';
			if (result && !_buffer) {
				_buffer = result.moveResult();
				_test._pool->take(14 * Step, *this);
				_buffer->giveBack();
			}
		}

		TestBuffers&			  _test;
		std::optional<LentBuffer> _buffer{};
	};

	take(14 * Step, 'a');
	auto again = Again{*this};
	_pool->take(14 * Step, again);
	take(14 * Step, 'b');
	buffers.clear();
	iocontext.poll();
	EXPECT_EQ("axb", events);

	buffers.clear();
	iocontext.restart();
	iocontext.poll();
	EXPECT_EQ("axbx", events);
}

TEST_F(TestBuffers, whatIsKeptIsFreedForOthers) {
	take(6 * Step, 'a');
	take(6 * Step, 'b');
	buffers.clear();
	EXPECT_EQ(12 * Step, memory.size());

	take(13 * Step, 'c');  // Does not fit beside them
	EXPECT_EQ("abc", events);
	EXPECT_EQ(13 * Step, memory.size());
	buffers.clear();

	auto const other = _pool->allocate(4 * Step);  // For something else
	EXPECT_TRUE(other.isOk());
	EXPECT_EQ(4 * Step, memory.size());
}

TEST_F(TestBuffers, someMemoryIsLeftForNewSessions) {
	take(7 * Step, 'a');
	take(7 * Step, 'b');
	take(1, 'c');
	iocontext.poll();
	EXPECT_EQ("ab", events);
	EXPECT_TRUE(_pool->allocate(2 * Step).isOk());
}

TEST_F(TestBuffers, nobodyWaitsForWhatCanNotBe) {
	take(17 * Step, 'a');
	EXPECT_EQ("a!", events);

	take(8 * Step, 'b');
	take(17 * Step, 'c');
	take(8 * Step, 'd');
	buffers.clear();
	iocontext.poll();
	EXPECT_EQ("a!bc!d", events);
}

TEST_F(TestBuffers, notMoreIsKeptThanTheLimit) {
	auto large = MemoryManager{4 * BufferPool::MaxIdleSize};
	_pool = std::make_shared<BufferPool>(_host, large);
	take(BufferPool::MaxIdleSize, 'a');
	take(BufferPool::MaxIdleSize, 'b');
	buffers.clear();
	EXPECT_EQ(BufferPool::MaxIdleSize, _pool->idleSize());
	EXPECT_EQ(BufferPool::MaxIdleSize, large.size());
	_pool.reset();
}

TEST_F(TestBuffers, canOutliveTheirPool) {
	take(1, 'a');
	take(16 * Step, 'b');
	_pool.reset();
	EXPECT_EQ(Step, memory.size());
	buffers.clear();
	EXPECT_EQ(0U, memory.size());
	iocontext.poll();
	EXPECT_EQ("a", events);
}

TEST_F(TestBuffers, canGoWhileSomebodyWaits) {
	take(14 * Step, 'a');
	take(Step, 'b');
	buffers.clear();
	_pool.reset();
	iocontext.poll();
	EXPECT_EQ("a", events);
	EXPECT_EQ(0U, memory.size());
}

TEST_F(TestBuffers, whoLeavesIsNotServed) {
	take(14 * Step, 'a');
	take(14 * Step, 'b');
	take(Step, 'c');
	EXPECT_EQ(2U, _pool->takeWaiting().now);
	_pool->leave(requests[1]);
	_pool->leave(requests[1]);  // This does nothing
	EXPECT_EQ(1U, _pool->takeWaiting().now);

	buffers.clear();
	iocontext.poll();
	EXPECT_EQ("ac", events);
}

TEST_F(TestBuffers, memoryOfSessionsIsCounted) {
	auto first = _pool->reserve(10 * Step);
	ASSERT_TRUE(first.isOk());
	EXPECT_EQ(10 * Step, _pool->reservedSize());
	EXPECT_EQ(0U, memory.size());
	EXPECT_FALSE(_pool->allocate(7 * Step).isOk());
	EXPECT_TRUE(_pool->allocate(6 * Step).isOk());

	EXPECT_FALSE(_pool->reserve(5 * Step).isOk());  // Large messages need the rest
	EXPECT_TRUE(_pool->reserve(4 * Step).isOk());
	EXPECT_EQ(10 * Step, _pool->reservedSize());

	{ auto const moved = first.moveResult(); }
	EXPECT_EQ(0U, _pool->reservedSize());
}

TEST_F(TestBuffers, sessionsThatEndMakeRoomForMessages) {
	auto maybeReserved = _pool->reserve(8 * Step);
	ASSERT_TRUE(maybeReserved.isOk());
	auto reserved = std::make_optional(maybeReserved.moveResult());
	take(4 * Step, 'a');
	take(4 * Step, 'b');
	iocontext.poll();
	EXPECT_EQ("a", events);

	reserved.reset();
	iocontext.restart();
	iocontext.poll();
	EXPECT_EQ("ab", events);
}

TEST_F(TestBuffers, keptOnesMakeRoomForSessions) {
	take(12 * Step, 'a');
	buffers.clear();
	EXPECT_EQ(12 * Step, _pool->idleSize());
	EXPECT_TRUE(_pool->reserve(8 * Step).isOk());
	EXPECT_EQ(0U, _pool->idleSize());
}

TEST_F(TestBuffers, reservedMemoryCanOutliveThePool) {
	auto const reserved = _pool->reserve(Step);
	EXPECT_TRUE(reserved.isOk());
	_pool.reset();
}
