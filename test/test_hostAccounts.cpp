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
 *	@file test/test_hostAccounts.cpp
 *	@brief		Names of the owners of files
 ******************************************************************************/
#include "hostAccounts.hpp"    // Class being tested.

#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>  // snprintf


using namespace Solace;
using namespace apsio::impl;


namespace /*anonymous*/ {

uint32 lookups = 0;

/// Name of an account that is different after each lookup.
StringView
nextName(uint32 id, AccountRecord& record) noexcept {
	lookups += 1;
	auto const length = snprintf(record, sizeof(record), "user%u-%u", id, lookups);
	return StringView{record, static_cast<StringView::size_type>(length)};
}

struct TestRememberedName : public ::testing::Test {
	void SetUp() override { lookups = 0; }

	RememberedName				_name{nextName};
	RememberedName::TimePoint	_now{std::chrono::steady_clock::now()};
};

}  // anonymous namespace


TEST_F(TestRememberedName, isLookedUpOnce) {
	EXPECT_EQ(StringView{"user0-1"}, _name.of(0, _now));  // Also for the first id there is
	EXPECT_EQ(StringView{"user0-1"}, _name.of(0, _now));
	EXPECT_EQ(StringView{"user0-1"}, _name.of(0, _now + RememberedName::Lifetime / 2));
	EXPECT_EQ(1U, lookups);
}

TEST_F(TestRememberedName, anotherIdHasAnotherName) {
	EXPECT_EQ(StringView{"user7-1"}, _name.of(7, _now));
	EXPECT_EQ(StringView{"user8-2"}, _name.of(8, _now));
	EXPECT_EQ(StringView{"user7-3"}, _name.of(7, _now));
}

TEST_F(TestRememberedName, isLookedUpAgainAfterAWhile) {
	EXPECT_EQ(StringView{"user7-1"}, _name.of(7, _now));
	_now += RememberedName::Lifetime;
	EXPECT_EQ(StringView{"user7-2"}, _name.of(7, _now));
	EXPECT_EQ(StringView{"user7-2"}, _name.of(7, _now + RememberedName::Lifetime / 2));
}

TEST(TestOwnerNames, areThoseOfTheHost) {
	OwnerNames names;
	AccountRecord record;
	for (uint32 const id : {0U, 3999999U, 0U}) {
		EXPECT_EQ(userName(id, record), names.user(id));
		EXPECT_EQ(groupName(id, record), names.group(id));
	}
}
