/*
*  Copyright (C) 2020 Ivan Ryabov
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
 *	@file test/test_lockTable.cpp
 *	@brief		Test suit for byte-range locks
 ******************************************************************************/
#include "lockTable.hpp"    // Class being tested.

#include <gtest/gtest.h>

#include <limits>

using namespace Solace;
using namespace apsio::impl;


namespace /*anonymous*/ {

constexpr size_t MaxLocks = 4;
constexpr uint64 EndOfFile = std::numeric_limits<uint64>::max();
kasofs::INode::Id const File{1, 1};

struct TestLockTable : public ::testing::Test {

	LockTable::Lock lock(LockTable::SessionId session, uint64 first, uint64 last, bool isExclusive = true) const {
		return {File, {first, last}, isExclusive, {session, 7, "host"}, 1};
	}

	bool acquire(LockTable::Lock const& wanted) { return *table.acquire(wanted, MaxLocks); }

	bool isFree(uint64 first, uint64 last) const { return !table.findConflict(lock(99, first, last)); }

	LockTable					table;
	LockTable::SessionId const	a{table.newSession()};
	LockTable::SessionId const	b{table.newSession()};
};

}  // anonymous namespace


TEST_F(TestLockTable, rangeOfRequest) {
	auto const bounded = LockTable::makeRange(10, 5);
	ASSERT_TRUE(bounded.isOk());
	EXPECT_EQ(10U, (*bounded).first);
	EXPECT_EQ(14U, (*bounded).last);

	auto const toEnd = LockTable::makeRange(10, 0);
	ASSERT_TRUE(toEnd.isOk());
	EXPECT_EQ(EndOfFile, (*toEnd).last);

	EXPECT_TRUE(LockTable::makeRange(EndOfFile, 1).isOk());
	EXPECT_TRUE(LockTable::makeRange(EndOfFile, 2).isError());
	EXPECT_TRUE(LockTable::makeRange(2, EndOfFile).isError());
}

TEST_F(TestLockTable, exclusiveLocksConflictWhereTheyOverlap) {
	ASSERT_TRUE(acquire(lock(a, 10, 19)));
	EXPECT_FALSE(acquire(lock(b, 19, 30)));
	EXPECT_FALSE(acquire(lock(b, 0, 10, false)));
	EXPECT_TRUE(acquire(lock(b, 20, 30)));
	EXPECT_TRUE(acquire(lock(b, 0, 9)));
}

TEST_F(TestLockTable, sharedLocksDoNotConflict) {
	ASSERT_TRUE(acquire(lock(a, 0, 9, false)));
	EXPECT_TRUE(acquire(lock(b, 0, 9, false)));
	EXPECT_FALSE(acquire(lock(b, 0, 9, true)));  // Upgrading conflicts with the other reader
}

TEST_F(TestLockTable, ownersAreToldApart) {
	ASSERT_TRUE(acquire(lock(a, 0, 9)));
	auto otherProcess = lock(a, 0, 9);
	otherProcess.owner.processId = 8;
	EXPECT_FALSE(acquire(otherProcess));

	auto otherFile = lock(b, 0, 9);
	otherFile.nodeId = {2, 2};
	EXPECT_TRUE(acquire(otherFile));
}

TEST_F(TestLockTable, newLockReplacesOwnLocksInRange) {
	ASSERT_TRUE(acquire(lock(a, 0, 29)));
	ASSERT_TRUE(acquire(lock(a, 10, 19, false)));
	EXPECT_EQ(3U, table.size());

	EXPECT_FALSE(acquire(lock(b, 9, 9, false)));
	EXPECT_TRUE(acquire(lock(b, 10, 19, false)));
	EXPECT_FALSE(acquire(lock(b, 20, 20, false)));
}

TEST_F(TestLockTable, releaseTrimsAndSplits) {
	ASSERT_TRUE(acquire(lock(a, 10, 39)));
	auto const owner = lock(a, 0, 0).owner;

	ASSERT_TRUE(table.release(File, {20, 24}, owner, MaxLocks).isOk());
	EXPECT_FALSE(isFree(19, 19));
	EXPECT_TRUE(isFree(20, 24));
	EXPECT_FALSE(isFree(25, 25));

	ASSERT_TRUE(table.release(File, {0, 14}, owner, MaxLocks).isOk());
	EXPECT_TRUE(isFree(0, 14));
	EXPECT_FALSE(isFree(15, 15));

	ASSERT_TRUE(table.release(File, {35, EndOfFile}, owner, MaxLocks).isOk());
	EXPECT_FALSE(isFree(34, 34));
	EXPECT_TRUE(isFree(35, EndOfFile));

	ASSERT_TRUE(table.release(File, {0, EndOfFile}, owner, MaxLocks).isOk());
	EXPECT_EQ(0U, table.size());
}

TEST_F(TestLockTable, numberOfLocksIsLimited) {
	for (uint64 i = 0; i < MaxLocks; ++i) {
		ASSERT_TRUE(acquire(lock(a, i * 10, i * 10 + 4)));
	}
	EXPECT_TRUE(table.acquire(lock(a, 100, 100), MaxLocks).isError());

	// Releasing the middle of a lock makes two of it
	auto const owner = lock(a, 0, 0).owner;
	EXPECT_TRUE(table.release(File, {2, 2}, owner, MaxLocks).isError());
	EXPECT_FALSE(isFree(2, 2));

	EXPECT_TRUE(acquire(lock(b, 100, 100)));  // The limit is each session's own
}

TEST_F(TestLockTable, releaseByFid) {
	auto second = lock(a, 10, 19);
	second.fid = 2;
	ASSERT_TRUE(acquire(lock(a, 0, 9)));
	ASSERT_TRUE(acquire(second));
	ASSERT_TRUE(acquire(lock(b, 20, 29)));

	table.releaseFid(a, 1);
	EXPECT_TRUE(isFree(0, 9));
	EXPECT_FALSE(isFree(10, 19));
	EXPECT_FALSE(isFree(20, 29));  // The same fid number of another session is another fid
	EXPECT_EQ(2U, table.size());

	// Releasing a fid with no locks is a no-op and does not disturb other sessions
	table.releaseFid(a, 99);
	EXPECT_EQ(2U, table.size());
	table.releaseFid(a, 2);
	EXPECT_EQ(1U, table.size());
	table.releaseFid(b, 1);
	EXPECT_EQ(0U, table.size());
}
