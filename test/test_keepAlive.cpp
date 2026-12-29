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
 *	@file test/test_keepAlive.cpp
 *	@brief		Test suit for apsio::impl::ProbeSchedule
 ******************************************************************************/
#include "keepAlive.hpp"  // Class being tested.

#include "testServer.hpp"

#include <solace/dialstring.hpp>

#include <asio/ip/tcp.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <netinet/tcp.h>  // TCP_KEEPIDLE
#include <sys/socket.h>
#endif


using namespace apsio::impl;
using namespace std::chrono_literals;


namespace /*anonymous*/ {

struct TestProbeSchedule : public ::testing::Test {
	/// Let time pass as in a server that wakes up when it is told to.
	template <typename OnTurn>
	void
	run(ProbeSchedule::Clock::duration duration, size_t chunkCount, OnTurn&& onTurn) {
		for (auto const end = _now + duration; _now < end;) {
			_now = std::max(_schedule.next(chunkCount), _now + 1ms);
			_schedule.advance(_now, chunkCount, [&](size_t slot, bool isBeginning) { onTurn(slot, isBeginning); });
		}
	}

	ProbeSchedule::TimePoint	_now{};
	ProbeSchedule				_schedule{_now};
};

}  // anonymous namespace


TEST_F(TestProbeSchedule, eachSlotHasOneTurnInAPeriod) {
	for (size_t const chunkCount : {1, 3, 64, 200}) {
		auto turns = std::vector<int>(chunkCount * ProbeSchedule::ChunkSize);
		auto const begin = _now;
		run(ProbeSchedule::Period - 5s, chunkCount, [&](size_t slot, bool begins) { turns.at(slot) += begins; });
		EXPECT_EQ(1, *std::ranges::max_element(turns)) << chunkCount;
		run(begin + ProbeSchedule::Period + 5s - _now, chunkCount, [&](size_t slot, bool begins) {
			turns.at(slot) += begins;
		});
		EXPECT_EQ(1, *std::ranges::min_element(turns)) << chunkCount;
	}
}


TEST_F(TestProbeSchedule, turnsAreSpreadEvenly) {
	constexpr size_t ChunkCount = 1000;	 // A million clients

	size_t most = 0;
	size_t total = 0;
	for (auto const end = _now + 10s; _now < end;) {
		size_t count = 0;
		run(1ms, ChunkCount, [&](size_t, bool begins) { count += begins; });
		most = std::max(most, count);
		total += count;
	}
	EXPECT_LE(most, 300);  // The smallest queue that is common has room for 1000
	EXPECT_NEAR(ChunkCount * ProbeSchedule::ChunkSize / 6.5536, total, 1000);
}


TEST_F(TestProbeSchedule, aTurnEndsBeforeTheSystemAsksAgain) {
	for (size_t const chunkCount : {1, 100}) {
		auto began = std::vector<ProbeSchedule::TimePoint>(chunkCount * ProbeSchedule::ChunkSize);
		size_t ended = 0;
		run(2 * ProbeSchedule::Period, chunkCount, [&](size_t slot, bool begins) {
			if (begins) {
				began.at(slot) = _now;
			} else if (began.at(slot) != ProbeSchedule::TimePoint{}) {
				ended += 1;
				ASSERT_LT(began.at(slot), _now);  // The probe was sent in between
				ASSERT_GT(began.at(slot) + 10s, _now);
			}
		});
		EXPECT_LT(began.size(), ended);
	}
}


TEST_F(TestProbeSchedule, isCalledRarelyForFewClients) {
	int count = 0;
	for (auto const end = _now + 60s; _now < end; ++count) {
		run(1ms, 1, [](size_t, bool) {});
	}
	EXPECT_LE(count, 16);
}


TEST_F(TestProbeSchedule, doesNotCatchUpAfterADelay) {
	constexpr size_t ChunkCount = 100;

	size_t count = 0;
	auto const onTurn = [&](size_t, bool begins) { count += begins; };
	run(1s, ChunkCount, onTurn);
	count = 0;
	_now += 30s;
	_schedule.advance(_now, ChunkCount, onTurn);
	EXPECT_LE(count, 100);
	EXPECT_LT(_now, _schedule.next(ChunkCount));
}


#if defined(__linux__)

namespace /*anonymous*/ {

using Tcp = asio::ip::tcp;

template <typename Value>
Value
optionOf(NativeSocket socket, int name) {
	auto value = Value{};
	socklen_t size = sizeof(value);
	EXPECT_EQ(0, ::getsockopt(socket, IPPROTO_TCP, name, &value, &size));
	return value;
}

/// The other end of a connection within this process.
NativeSocket
peerOf(Tcp::socket const& client) {
	auto const wanted = client.local_endpoint();
	for (NativeSocket socket = 0; socket < 1024; ++socket) {
		auto address = Tcp::endpoint{};
		auto size = static_cast<socklen_t>(address.capacity());
		if (::getpeername(socket, address.data(), &size) == 0 && address == wanted) {
			return socket;
		}
	}
	return Socket::None;
}

}  // anonymous namespace


TEST(TestKeepAlive, aSilentClientIsAskedAtOnce) {
	auto iocontext = asio::io_context{};
	auto acceptor = Tcp::acceptor{iocontext, {asio::ip::address_v4::loopback(), 0}};
	auto client = Tcp::socket{iocontext};
	client.connect(acceptor.local_endpoint());
	auto accepted = acceptor.accept();
	auto const silence = [&]() { return optionOf<tcp_info>(accepted.native_handle(), TCP_INFO).tcpi_last_ack_recv; };

	enableKeepAlive(accepted.native_handle());
	std::this_thread::sleep_for(1200ms);
	EXPECT_LE(1100U, silence());

	setKeepAliveIdle(accepted.native_handle(), 1);
	std::this_thread::sleep_for(200ms);
	EXPECT_GE(1000U, silence());  // It has answered
}


TEST(TestKeepAlive, theServerBeginsAndEndsTurns) {
	auto loop = TestLoop{};
	auto vfs = kasofs::Vfs{kasofs::User{0, 0}, kasofs::FilePermissions{0777}};
	auto endpoint = Tcp::acceptor{loop, {asio::ip::address_v4::loopback(), 0}}.local_endpoint();
	auto const port = std::to_string(endpoint.port());
	auto server = TestServer{loop, vfs};
	ASSERT_TRUE(server.listen({Solace::kProtocolTCP, "127.0.0.1", Solace::StringView{port.c_str()}}, {}).isOk());

	auto client = Tcp::socket{loop};
	client.connect(endpoint);
	loop.run_for(50ms);
	auto const accepted = peerOf(client);
	ASSERT_NE(Socket::None, accepted);
	EXPECT_EQ(KeepAliveIdle, optionOf<int>(accepted, TCP_KEEPIDLE));

	// It has one of the first slots, so its turn is soon
	auto const waitFor = [&](int idle) {
		for (auto const end = TestLoop::Clock::now() + 10s; TestLoop::Clock::now() < end;) {
			loop.run_for(10ms);
			if (optionOf<int>(accepted, TCP_KEEPIDLE) == idle) {
				return true;
			}
		}
		return false;
	};
	EXPECT_TRUE(waitFor(KeepAliveIdleInTurn));
	EXPECT_TRUE(waitFor(KeepAliveIdle));
}

#endif  // __linux__
