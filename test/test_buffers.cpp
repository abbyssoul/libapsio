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

#include <string>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace {

constexpr BufferPool::size_type Step = BufferPool::SizeStep;

struct TestBuffers : public ::testing::Test {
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

		TestBuffers& _test;
		char		 _name;
	};

	/// Ask for a buffer. What comes of it is added to 'events'.
	void take(BufferPool::size_type size, char name) { _pool->take(size, std::make_shared<Request>(*this, name)); }

	MemoryManager				memory{16 * Step};  // 14 of them can be lent
	asio::io_context			iocontext;
	std::shared_ptr<BufferPool>	_pool{std::make_shared<BufferPool>(iocontext, memory)};
	std::vector<LentBuffer>		buffers;
	std::string					events;
};

}  // anonymous namespace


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
	_pool = std::make_shared<BufferPool>(iocontext, large);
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
