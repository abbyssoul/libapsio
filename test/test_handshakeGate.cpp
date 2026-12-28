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
 * libapsio: Unit tests of the limit of handshakes
 *	@file test/test_handshakeGate.cpp
 ******************************************************************************/
#include "handshakeGate.hpp"  // Class being tested

#include "shardMember.hpp"

#include <gtest/gtest.h>

#include <asio/ip/tcp.hpp>

#include <deque>
#include <memory>
#include <string>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace {

using Answer = HandshakeGate::Answer;

struct TestHandshakeGate : public ::testing::Test {
	/// A client that has sent its first message.
	struct Client final : ShardMember {
		void advance(Event const&) override {}
		void onClock(TimePoint) override {}
		void endWithoutMemory() noexcept override {}
		void abandon() noexcept override {}

		std::unique_ptr<HandshakePlace> place{std::make_unique<HandshakePlace>()};
	};

	static constexpr size_t Places = 20;

	TestHandshakeGate() {
		auto acceptor = asio::ip::tcp::acceptor{iocontext, {asio::ip::address_v4::loopback(), 0}};
		peer.connect(acceptor.local_endpoint());
		acceptor.accept(socket);
		socket.non_blocking(true);
	}

	Client& add() { return clients.emplace_back(); }

	Answer ask(Client& client) { return gate->ask(*client.place, client, socket.native_handle(), now); }

	/// @return How many were told to ask again.
	size_t deliver() {
		size_t count = 0;
		gate->deliver(now, [&](ShardMember&) { ++count; });
		return count;
	}

	/// As many as there are places, and some more.
	void fill(size_t waitingCount) {
		for (size_t i = 0; i < Places + waitingCount; ++i) {
			EXPECT_EQ(i < Places ? Answer::Go : Answer::Wait, ask(add())) << i;
		}
	}

	MemoryManager						memory{HandshakeGate::ShareOfMemory * Places * HandshakeGate::MemoryOfOne};
	asio::io_context					iocontext;
	TurnHost							host{iocontext};
	std::shared_ptr<BufferPool>			buffers{std::make_shared<BufferPool>(host, memory)};
	std::unique_ptr<HandshakeGate>		gate{std::make_unique<HandshakeGate>(*buffers)};
	asio::ip::tcp::socket				peer{iocontext};
	asio::ip::tcp::socket				socket{iocontext};  //!< Nothing has arrived there
	Clock::TimePoint					now{Clock::Source::now()};
	std::deque<Client>					clients;
};

}  // anonymous namespace


TEST_F(TestHandshakeGate, memoryDecidesHowManyGoOn) {
	EXPECT_EQ(Places, gate->maxPlaces());
	fill(2);
	EXPECT_EQ(Places, gate->takenCount());
	EXPECT_EQ(2U, gate->waitingCount());
	EXPECT_EQ(Places * HandshakeGate::MemoryOfOne, buffers->reservedSize());

	clients.clear();
	EXPECT_EQ(0U, gate->takenCount());
	EXPECT_EQ(0U, gate->waitingCount());
	EXPECT_EQ(0U, buffers->reservedSize());
}

TEST_F(TestHandshakeGate, whoeverHasAPlaceKeepsIt) {
	fill(0);
	now += std::chrono::hours{1};
	EXPECT_EQ(0U, deliver());
	EXPECT_EQ(Answer::Go, ask(clients.front()));
	EXPECT_FALSE(gate->nextLook(now));  // Nobody else wants it
}

TEST_F(TestHandshakeGate, thoseWhoWaitGoOnInTheirOrder) {
	fill(3);
	EXPECT_EQ(0U, deliver());
	clients[4].place.reset();
	EXPECT_TRUE(gate->isPlaceFree());

	EXPECT_EQ(1U, deliver());
	EXPECT_FALSE(gate->isPlaceFree());
	EXPECT_EQ(Answer::Go, ask(clients[Places]));
	EXPECT_EQ(Answer::Wait, ask(clients[Places + 1]));
}

TEST_F(TestHandshakeGate, nobodyOvertakesThoseWhoWait) {
	fill(1);
	clients[0].place.reset();
	EXPECT_EQ(Answer::Wait, ask(add()));
}

TEST_F(TestHandshakeGate, silentClientLosesItsPlace) {
	fill(1);
	now += HandshakeGate::MaxTime - std::chrono::milliseconds{1};
	EXPECT_EQ(0U, deliver());
	EXPECT_TRUE(gate->nextLook(now));

	now += std::chrono::milliseconds{1};
	EXPECT_EQ(2U, deliver());
	EXPECT_EQ(Answer::TooLate, ask(clients[0]));
	EXPECT_EQ(Answer::Go, ask(clients[1]));
	EXPECT_EQ(Answer::Go, ask(clients[Places]));
	EXPECT_EQ(Places, gate->takenCount());
	EXPECT_EQ(Places * HandshakeGate::MemoryOfOne, buffers->reservedSize());

	clients[0].place.reset();  // This does not give back what it has not
	EXPECT_EQ(Places, gate->takenCount());
}

TEST_F(TestHandshakeGate, thereIsLessTimeInACrowd) {
	fill(HandshakeGate::Crowd);
	now += HandshakeGate::MaxTimeInCrowd;
	EXPECT_LE(2U, deliver());
}

TEST_F(TestHandshakeGate, clientsThatNeverFinishGetLessTime) {
	for (int i = 0; i < 100; ++i) {
		while (gate->waitingCount() < HandshakeGate::Crowd) {
			ask(add());
		}
		EXPECT_LE(HandshakeGate::MinTime, gate->timeInCrowd());
		now += gate->timeInCrowd();
		EXPECT_LE(2U, deliver());
	}
	EXPECT_EQ(HandshakeGate::MinTime, gate->timeInCrowd());

	// Those who do finish get back all of it
	for (auto& client : clients) {
		if (ask(client) == Answer::Go) {
			for (int i = 0; i < 100; ++i) {
				client.place->finish();
			}
		}
	}
	EXPECT_EQ(HandshakeGate::MaxTimeInCrowd, gate->timeInCrowd());
}

TEST_F(TestHandshakeGate, fewWhoAreLostChangeNothing) {
	fill(HandshakeGate::Crowd);
	for (int i = 0; i < 20; ++i) {
		clients[1].place->finish();
	}
	now += HandshakeGate::MaxTimeInCrowd;
	deliver();
	EXPECT_LT(gate->timeInCrowd(), HandshakeGate::MaxTimeInCrowd);
	for (int i = 0; i < 3 * int{HandshakeGate::MaxInTurn}; ++i) {
		clients[Places + 1].place->finish();
	}
	EXPECT_EQ(HandshakeGate::MaxTimeInCrowd, gate->timeInCrowd());
}

TEST_F(TestHandshakeGate, clientThatHasSentSomethingWaitsForUs) {
	fill(1);
	peer.send(asio::buffer("x", 1));
	while (!hasArrived(socket.native_handle())) {}

	now += HandshakeGate::MaxTime;
	EXPECT_EQ(0U, deliver());
	now += HandshakeGate::MaxTimeOfAnybody;	 // It could do that byte by byte
	EXPECT_EQ(2U, deliver());
}

TEST_F(TestHandshakeGate, fewBeginInOneTurn) {
	fill(HandshakeGate::MaxInTurn + 1);
	for (size_t i = 0; i < Places; ++i) {
		clients[i].place.reset();
	}
	EXPECT_EQ(HandshakeGate::MaxInTurn, deliver());
	EXPECT_TRUE(gate->isPlaceFree());  // For the next turn
	EXPECT_EQ(1U, deliver());
	EXPECT_FALSE(gate->isPlaceFree());
}

TEST_F(TestHandshakeGate, oneCanAlwaysGoOn) {
	auto const all = buffers->reserveForWork(memory.capacity());
	ASSERT_TRUE(all.isOk());
	EXPECT_EQ(Answer::Go, ask(add()));
	EXPECT_EQ(Answer::Wait, ask(add()));

	clients[0].place.reset();
	EXPECT_EQ(1U, deliver());
	EXPECT_EQ(Answer::Go, ask(clients[1]));
}

TEST_F(TestHandshakeGate, sessionsCanOutliveIt) {
	fill(1);
	gate.reset();
	EXPECT_EQ(0U, buffers->reservedSize());
	clients.clear();
}
