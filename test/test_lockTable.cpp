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

#include <chrono>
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

TEST_F(TestLockTable, waitersAreTold) {
	struct Counter final : public LockTable::Waiter {
		void onLockFree() noexcept override { count += 1; }
		int	 count{0};
	};
	auto first	= Counter{};
	auto second = Counter{};

	ASSERT_TRUE(acquire(lock(a, 0, 19)));
	{
		auto const wait		  = LockTable::Wait{table, lock(b, 0, 9), first};
		auto const sharedWait = LockTable::Wait{table, lock(b, 10, 19, false), second};
		ASSERT_TRUE(table.release(File, {0, 4}, lock(a, 0, 0).owner, MaxLocks).isOk());
		EXPECT_EQ(0, first.count);  // Only a part of it
		ASSERT_TRUE(table.release(File, {5, 9}, lock(a, 0, 0).owner, MaxLocks).isOk());
		EXPECT_EQ(1, first.count);
		EXPECT_EQ(0, second.count);
		ASSERT_TRUE(acquire(lock(a, 10, 19, false)));  // It is shared from now on
		EXPECT_EQ(1, second.count);
		table.releaseFid(a, 1);
		EXPECT_EQ(2, second.count);
	}

	auto const count = first.count;
	ASSERT_TRUE(acquire(lock(a, 0, 19)));
	table.releaseFid(a, 1);
	EXPECT_EQ(count, first.count);
	EXPECT_EQ(2, second.count);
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


//----------------------------------------------------------------------------------------------------------------------
// Locks of clients that were cut off
//----------------------------------------------------------------------------------------------------------------------

namespace /*anonymous*/ {

using namespace std::chrono_literals;

struct TestKeptLocks : public TestLockTable {

	/// A lock of an owner who can return, also in another session.
	LockTable::Lock kept(LockTable::SessionId session, uint64 first, uint64 last, bool isExclusive = true) const {
		return {File, {first, last}, isExclusive, {session, 7, "random-1", {1000, 1000}, true}, 1, 5};
	}

	void endSession(LockTable::SessionId session, LockTable::TimePoint at) {
		auto hold = kasofs::Vfs::Hold{};
		table.keep(session, 1, hold, at);
		table.releaseFid(session, 1);
	}

	bool reclaim(LockTable::Lock const& wanted, LockTable::TimePoint at, bool isRecent = false) {
		return *table.reclaim(wanted, MaxLocks, isRecent, at);
	}

	LockTable::TimePoint const	now{LockTable::TimePoint{} + 1h};
};

}  // anonymous namespace


TEST_F(TestKeptLocks, onlyTheOwnerGetsThemBack) {
	ASSERT_TRUE(acquire(kept(a, 0, 9)));
	endSession(a, now);
	EXPECT_FALSE(isFree(0, 9));

	auto other = kept(b, 0, 9);
	other.owner.clientId = "random-2";
	EXPECT_FALSE(reclaim(other, now + 1s));
	other = kept(b, 0, 9);
	other.owner.user = {1001, 1000};
	EXPECT_FALSE(reclaim(other, now + 1s));

	EXPECT_TRUE(reclaim(kept(b, 0, 9), now + 1s));
	EXPECT_EQ(1U, table.size());
	table.expire(now + 1h);
	EXPECT_FALSE(isFree(0, 9));  // It is a lock of the new session now
	table.releaseFid(b, 1);
	EXPECT_EQ(0U, table.size());
}

TEST_F(TestKeptLocks, theyExpire) {
	EXPECT_FALSE(table.nextExpiry().has_value());
	ASSERT_TRUE(acquire(kept(a, 0, 9)));
	endSession(a, now);
	ASSERT_EQ(now + LockTable::KeepTime, table.nextExpiry());

	table.expire(now + LockTable::KeepTime - 1ms);
	EXPECT_FALSE(isFree(0, 9));
	table.expire(now + LockTable::KeepTime);
	EXPECT_TRUE(isFree(0, 9));
	EXPECT_EQ(0U, table.size());
	EXPECT_FALSE(table.nextExpiry().has_value());

	// Somebody else can have had it since, so the owner must know
	EXPECT_FALSE(reclaim(kept(b, 0, 9), now + LockTable::KeepTime, true));
}

TEST_F(TestKeptLocks, ownerReturnsBeforeTheOldSessionEnds) {
	ASSERT_TRUE(acquire(kept(a, 0, 9)));
	EXPECT_TRUE(reclaim(kept(b, 0, 9), now));
	endSession(a, now);
	EXPECT_FALSE(table.nextExpiry().has_value());
	EXPECT_FALSE(isFree(0, 9));
	EXPECT_EQ(1U, table.size());
}

TEST_F(TestKeptLocks, ownerReleasesOrChangesThemWithoutAsking) {
	ASSERT_TRUE(acquire(kept(a, 0, 29)));
	endSession(a, now);
	EXPECT_TRUE(acquire(kept(b, 0, 9, false)));
	ASSERT_TRUE(table.release(File, {10, 19}, kept(b, 0, 0).owner, MaxLocks).isOk());
	EXPECT_TRUE(isFree(10, 19));
	EXPECT_FALSE(isFree(20, 29));

	table.expire(now + 1h);
	EXPECT_TRUE(isFree(20, 29));
	table.releaseFid(b, 1);
	EXPECT_EQ(0U, table.size());
}

TEST_F(TestKeptLocks, onlyWhatWasHeldIsGivenBack) {
	ASSERT_TRUE(acquire(kept(a, 0, 9)));
	ASSERT_TRUE(acquire(kept(a, 10, 19, false)));
	EXPECT_FALSE(reclaim(kept(b, 0, 20, false), now));
	EXPECT_FALSE(reclaim(kept(b, 0, 19), now));
	EXPECT_TRUE(reclaim(kept(b, 0, 19, false), now));  // Weaker than a part of it was
	EXPECT_EQ(1U, table.size());
}

TEST_F(TestKeptLocks, othersAreReleasedWithTheSession) {
	ASSERT_TRUE(acquire(lock(a, 0, 9)));
	endSession(a, now);
	EXPECT_EQ(0U, table.size());
	EXPECT_FALSE(table.nextExpiry().has_value());

	// Without a name of its own, a client is somebody else in each session
	ASSERT_TRUE(acquire(lock(a, 0, 9)));
	EXPECT_FALSE(reclaim(lock(b, 0, 9), now));
}

TEST_F(TestKeptLocks, theirNumberIsLimited) {
	constexpr size_t PerSession = 256;
	auto last = LockTable::SessionId{0};
	for (size_t taken = 0; taken <= LockTable::MaxKept; taken += PerSession) {
		last = table.newSession();
		for (size_t i = 0; i < PerSession; ++i) {
			ASSERT_TRUE(*table.acquire(kept(last, 2 * (taken + i), 2 * (taken + i)), PerSession));
		}
		endSession(last, now);
	}
	EXPECT_EQ(LockTable::MaxKept, table.size());
	table.releaseKept();
	EXPECT_EQ(0U, table.size());
}

TEST_F(TestKeptLocks, afterARestart) {
	auto restarted = LockTable{now};
	auto const wanted = kept(1, 0, 9);
	auto const isGivenBack = [&](uint64 path, auto after, bool isRecent = true) {
		auto lock = wanted;
		lock.path = path;
		auto const result = *restarted.reclaim(lock, MaxLocks, isRecent, now + after);
		restarted.releaseFid(1, 1);
		return result;
	};

	EXPECT_TRUE(isGivenBack(5, 1s));
	EXPECT_FALSE(isGivenBack(5, 1s, false));  // The server before may have given it to others
	EXPECT_FALSE(isGivenBack(5, LockTable::KeepTime));

	// Somebody was faster, and has released it already
	auto other = lock(2, 5, 5, false);
	other.path = 5;
	restarted.noteTaken(other, now + 1s);
	EXPECT_FALSE(isGivenBack(5, 2s));
	EXPECT_TRUE(isGivenBack(6, 2s));

	auto shared = wanted;
	shared.isExclusive = false;
	EXPECT_TRUE(*restarted.reclaim(shared, MaxLocks, true, now + 2s));

	// It does not know what it has forgotten
	for (uint64 i = 0; i <= LockTable::MaxKept; ++i) {
		other.path = 100 + i;
		restarted.noteTaken(other, now + 3s);
	}
	EXPECT_FALSE(isGivenBack(6, 4s));
}
