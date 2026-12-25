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
 *	@file test/test_sendGate.cpp
 *	@brief		Turns to send large responses
 ******************************************************************************/
#include "sendGate.hpp"    // Class being tested.

#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <vector>


using namespace apsio::impl;


namespace /*anonymous*/ {

struct FakeSender final : public SendGate::Sender {
	void onSendTurn() override {
		turns += 1;
		if (gateToLeave) {
			gateToLeave->leave(*this);
		}
	}

	bool hasArrived() noexcept override { return isReceived; }

	int			turns{0};
	bool		isReceived{false};
	SendGate*	gateToLeave{nullptr};  //!< Leave when it is this one's turn, as a session does that has ended
};


struct TestSendGate : public ::testing::Test {
	/// Senders that have asked for a turn. The first MaxTurns get one.
	std::vector<std::shared_ptr<FakeSender>> enter(size_t count) {
		std::vector<std::shared_ptr<FakeSender>> senders;
		for (size_t i = 0; i < count; ++i) {
			senders.push_back(std::make_shared<FakeSender>());
			_gate->enter(senders.back());
		}
		return senders;
	}

	void runFor(std::chrono::milliseconds time) {
		_iocontext.restart();
		_iocontext.run_for(time);
	}

	asio::io_context			_iocontext;
	std::shared_ptr<SendGate>	_gate{std::make_shared<SendGate>(_iocontext)};
};

constexpr auto AWhile = std::chrono::milliseconds{20};

}  // anonymous namespace


TEST_F(TestSendGate, aTurnLastsUntilAllHasArrived) {
	auto const senders = enter(SendGate::MaxTurns);
	auto const late = std::make_shared<FakeSender>();
	EXPECT_FALSE(_gate->enter(late));

	senders[3]->isReceived = true;  // Of what was written so far
	runFor(AWhile);
	EXPECT_EQ(0, late->turns);

	senders[3]->isReceived = false;
	_gate->onWritten(*senders[3]);
	runFor(AWhile);
	EXPECT_EQ(0, late->turns);

	senders[3]->isReceived = true;
	runFor(AWhile);
	EXPECT_EQ(1, late->turns);
	EXPECT_EQ(SendGate::MaxTurns, _gate->turnCount());
}

TEST_F(TestSendGate, turnsThatAreOverAreFoundWithoutWaiting) {
	auto const senders = enter(SendGate::MaxTurns);
	for (auto const& sender : senders) {
		_gate->onWritten(*sender);
		sender->isReceived = true;
	}
	EXPECT_EQ(SendGate::MaxTurns, _gate->turnCount());
	runFor(AWhile);
	EXPECT_TRUE(_gate->enter(std::make_shared<FakeSender>()));
}

TEST_F(TestSendGate, whatArrivesAtOnceEndsTheTurn) {
	auto const sender = enter(1).front();
	sender->isReceived = true;
	_gate->onWritten(*sender);
	EXPECT_EQ(0U, _gate->turnCount());
}

TEST_F(TestSendGate, turnsAreGivenInOrder) {
	auto const senders = enter(SendGate::MaxTurns + 2);
	_gate->leave(*senders[0]);
	EXPECT_EQ(0, senders[SendGate::MaxTurns]->turns);  // Not in the middle of that
	runFor(AWhile);
	EXPECT_EQ(1, senders[SendGate::MaxTurns]->turns);
	EXPECT_EQ(0, senders[SendGate::MaxTurns + 1]->turns);
}

TEST_F(TestSendGate, slowClientsDoNotKeepOthersWaiting) {
	auto const senders = enter(2 * SendGate::MaxTurns);
	runFor(SendGate::MaxTurnTime + std::chrono::milliseconds{200});
	for (size_t i = SendGate::MaxTurns; i < senders.size(); ++i) {
		EXPECT_EQ(1, senders[i]->turns) << i;
	}
}

TEST_F(TestSendGate, whoGoesOnSendingKeepsTheTurnUnlessOthersWait) {
	auto const senders = enter(SendGate::MaxTurns);
	EXPECT_TRUE(_gate->enter(senders[0]));
	EXPECT_EQ(SendGate::MaxTurns, _gate->turnCount());

	auto const late = std::make_shared<FakeSender>();
	EXPECT_FALSE(_gate->enter(late));
	EXPECT_FALSE(_gate->enter(senders[0]));
	runFor(AWhile);
	EXPECT_EQ(1, late->turns);
	EXPECT_EQ(0, senders[0]->turns);

	_gate->leave(*late);
	runFor(AWhile);
	EXPECT_EQ(1, senders[0]->turns);
}

TEST_F(TestSendGate, sendersThatHaveEndedAreSkipped) {
	auto const owners = enter(SendGate::MaxTurns);
	auto const ended = enter(3 * SendGate::MaxTurns);
	for (auto const& sender : ended) {
		sender->gateToLeave = _gate.get();
	}
	auto const last = std::make_shared<FakeSender>();
	_gate->enter(last);
	_gate->leave(*owners[0]);
	runFor(AWhile);
	EXPECT_EQ(1, last->turns);
	EXPECT_EQ(1, ended.back()->turns);
}

TEST_F(TestSendGate, destroyedSendersHaveNoTurn) {
	enter(SendGate::MaxTurns);
	auto const late = std::make_shared<FakeSender>();
	if (!_gate->enter(late)) {
		runFor(AWhile);
		EXPECT_EQ(1, late->turns);
	}
	EXPECT_EQ(1U, _gate->turnCount());
}

TEST_F(TestSendGate, nothingKeepsTheContextBusy) {
	auto const senders = enter(SendGate::MaxTurns + 1);
	for (auto const& sender : senders) {
		_gate->leave(*sender);
	}
	runFor(AWhile);
	EXPECT_TRUE(_iocontext.stopped());
}

TEST_F(TestSendGate, canGoWhileSendersWait) {
	auto const waiting = enter(SendGate::MaxTurns + 100).back();
	EXPECT_EQ(2, waiting.use_count());
	_gate.reset();
	EXPECT_EQ(1, waiting.use_count());
	runFor(AWhile);
	EXPECT_EQ(0, waiting->turns);
}
