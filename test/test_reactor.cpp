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
 *	@file test/test_reactor.cpp
 *	@brief		Test suit for apsio::impl::EpollReactor and AsioReactor, which have to do the same
 ******************************************************************************/
#include "reactor.hpp"  // Being tested.

#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>
#include <asio/write.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <functional>  // std::identity
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>


using namespace apsio::impl;
using namespace std::chrono_literals;


namespace {

TEST(TestHandle, isOneNumber) {
	auto const handle = Handle{Handle::Kind::Gateway, 0xabcdef, 0x12345678};
	EXPECT_EQ(0x01abcdef12345678U, handle.pack());
	EXPECT_EQ(handle, Handle::unpack(handle.pack()));
	EXPECT_EQ((Handle{Handle::Kind::Member, 0, 7}), Handle::unpack((Handle{Handle::Kind::Member, 1 << 24, 7}).pack()));
}


template <typename ReactorType>
struct TestReactor : public ::testing::Test {
	using Tcp = asio::ip::tcp;
	using Clock = std::chrono::steady_clock;

	/// A connection. The reactor watches one end.
	struct Pair {
		explicit Pair(asio::io_context& iocontext)
			: client{iocontext}
		{
			auto acceptor = Tcp::acceptor{iocontext, {asio::ip::address_v4::loopback(), 0}};
			client.connect(acceptor.local_endpoint());
			asio::error_code ec;
			served = acceptConnection(acceptor.native_handle(), ec);
			EXPECT_FALSE(ec) << ec.message();
		}

		Tcp::socket	client;
		Socket		served{};
	};

	void SetUp() override {
		auto maybeReactor = ReactorType::make();
		ASSERT_TRUE(maybeReactor);
		_reactor = maybeReactor.moveResult();
	}

	/// The last event of those that come first within some time, if there are any.
	std::optional<Event> next(std::chrono::milliseconds time = 1s) {
		auto const end = Clock::now() + time;
		for (auto left = time; left >= 0ms; left = std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now())) {
			auto const events = _reactor->wait(left);
			if (!events.empty()) {
				return events.back();
			}
			if (Clock::now() >= end) {
				break;
			}
		}
		return std::nullopt;
	}

	asio::io_context				_iocontext;
	std::unique_ptr<ReactorType>	_reactor;
};

struct Names {
	template <typename T>
	static std::string GetName(int) {
		return std::is_same_v<T, AsioReactor> ? "Asio" : "Epoll";
	}
};

#if defined(__linux__)
using Reactors = ::testing::Types<EpollReactor, AsioReactor>;
#else
using Reactors = ::testing::Types<AsioReactor>;
#endif
TYPED_TEST_SUITE(TestReactor, Reactors, Names);

constexpr auto AMoment = 30ms;
constexpr auto Name = Handle{Handle::Kind::Member, 3, 5};

}  // anonymous namespace


TYPED_TEST(TestReactor, tellsOfDataUntilItIsTaken) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	ASSERT_FALSE(this->_reactor->add(pair.served.native(), Name, {.read = true}));
	EXPECT_FALSE(this->next(AMoment));

	asio::write(pair.client, asio::buffer("abc", 3));
	for (int i = 0; i < 3; ++i) {
		auto const event = this->next();
		ASSERT_TRUE(event) << i;
		EXPECT_EQ(Name, event->handle);
		EXPECT_TRUE(event->isReadable);
		EXPECT_FALSE(event->isWritable);
		EXPECT_FALSE(event->isHungUp);
	}

	Solace::byte data[8];
	asio::error_code ec;
	EXPECT_EQ(3U, pair.served.receive(Solace::wrapMemory(data), ec));
	this->next(AMoment);  // One may be on its way still
	EXPECT_FALSE(this->next(AMoment));
}

TYPED_TEST(TestReactor, tellsOnlyWhatIsWanted) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	auto const socket = pair.served.native();
	asio::write(pair.client, asio::buffer("abc", 3));
	ASSERT_FALSE(this->_reactor->add(socket, Name, {.write = true}));
	auto event = this->next();
	ASSERT_TRUE(event);
	EXPECT_FALSE(event->isReadable);
	EXPECT_TRUE(event->isWritable);

	auto const other = Handle{Handle::Kind::Gateway, 9, 9};
	ASSERT_FALSE(this->_reactor->change(socket, other, {.read = true}));
	event = this->next();
	ASSERT_TRUE(event);
	EXPECT_EQ(other, event->handle);
	EXPECT_TRUE(event->isReadable);
	EXPECT_FALSE(event->isWritable);

	ASSERT_FALSE(this->_reactor->change(socket, other, {}));
	EXPECT_FALSE(this->next(AMoment));
}

TYPED_TEST(TestReactor, tellsWhenTheClientHasLeft) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	ASSERT_FALSE(this->_reactor->add(pair.served.native(), Name, {.read = true}));
	EXPECT_FALSE(this->next(AMoment));
	pair.client.close();
	auto const event = this->next();
	ASSERT_TRUE(event);
	EXPECT_TRUE(event->isReadable || event->isHungUp);
}

TYPED_TEST(TestReactor, forgetsWhatIsRemoved) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	auto const socket = pair.served.native();
	ASSERT_FALSE(this->_reactor->add(socket, Name, {.read = true}));
	EXPECT_FALSE(this->next(AMoment));
	this->_reactor->remove(socket);
	this->_reactor->remove(socket);	 // This does nothing
	asio::write(pair.client, asio::buffer("abc", 3));
	EXPECT_FALSE(this->next(AMoment));
	EXPECT_TRUE(pair.served.isOpen());

	ASSERT_FALSE(this->_reactor->add(socket, Name, {.read = true}));
	EXPECT_TRUE(this->next());
}

TYPED_TEST(TestReactor, watchesUnixSockets) {
	using Local = asio::local::stream_protocol;
	auto const place = std::random_device{}();
	auto const path = (std::filesystem::temp_directory_path() / ("reactor-" + std::to_string(place))).string();
	auto acceptor = Local::acceptor{this->_iocontext, Local::endpoint{path}, false};
	auto client = Local::socket{this->_iocontext};
	client.connect(acceptor.local_endpoint());
	asio::error_code ec;
	auto served = acceptConnection(acceptor.native_handle(), ec);
	std::filesystem::remove(path);
	ASSERT_FALSE(ec) << ec.message();

	ASSERT_FALSE(this->_reactor->add(served.native(), Name, {.read = true}));
	EXPECT_FALSE(this->next(AMoment));
	asio::write(client, asio::buffer("abc", 3));
	auto const event = this->next();
	ASSERT_TRUE(event);
	EXPECT_TRUE(event->isReadable);

	this->_reactor->remove(served.native());
	ASSERT_FALSE(this->_reactor->add(served.native(), Name, {.read = true}));
	EXPECT_TRUE(this->next());
	this->_reactor->remove(served.native());
}

TYPED_TEST(TestReactor, aSocketCanBeRemovedWithItsEvent) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	ASSERT_FALSE(this->_reactor->add(pair.served.native(), Name, {.read = true}));
	asio::write(pair.client, asio::buffer("abc", 3));
	ASSERT_TRUE(this->next());
	this->_reactor->remove(pair.served.native());
	pair.served.close();
	EXPECT_FALSE(this->next(AMoment));
}

TYPED_TEST(TestReactor, waitsNoLongerThanToldTo) {
	using Clock = std::chrono::steady_clock;

	auto const start = Clock::now();
	EXPECT_TRUE(this->_reactor->wait(0ms).empty());
	EXPECT_GT(start + 1s, Clock::now());
	EXPECT_FALSE(this->next(AMoment));
	EXPECT_LE(start + AMoment, Clock::now());
	EXPECT_GT(start + 5s, Clock::now());
}

TYPED_TEST(TestReactor, canBeWoken) {
	this->_reactor->wake();	 // Before it waits
	this->_reactor->wake();
	EXPECT_TRUE(this->_reactor->wait(-1ms).empty());
	EXPECT_FALSE(this->next(AMoment));

	for (int i = 0; i < 100; ++i) {
		auto other = std::thread{[this, i]() {
			if (i % 2 == 0) {
				std::this_thread::sleep_for(1ms);
			}
			this->_reactor->wake();
		}};
		EXPECT_TRUE(this->_reactor->wait(-1ms).empty());  // It would never end otherwise
		other.join();
	}
}

TYPED_TEST(TestReactor, tellsOfDataWhenWoken) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	ASSERT_FALSE(this->_reactor->add(pair.served.native(), Name, {.read = true}));
	asio::write(pair.client, asio::buffer("abc", 3));
	this->_reactor->wake();
	auto const event = this->next();
	ASSERT_TRUE(event);
	EXPECT_EQ(Name, event->handle);
}

TYPED_TEST(TestReactor, watchesManySockets) {
	std::vector<std::unique_ptr<typename TestFixture::Pair>> pairs;
	for (Solace::uint32 i = 0; i < 2 * TypeParam::MaxEvents; ++i) {
		auto& pair = *pairs.emplace_back(std::make_unique<typename TestFixture::Pair>(this->_iocontext));
		ASSERT_FALSE(this->_reactor->add(pair.served.native(), {Handle::Kind::Member, 0, i}, {.read = true}));
		asio::write(pair.client, asio::buffer("abc", 3));
	}

	auto isFound = std::array<bool, 2 * TypeParam::MaxEvents>{};
	for (int i = 0; i < 1000 && !std::ranges::all_of(isFound, std::identity{}); ++i) {
		for (auto const& event : this->_reactor->wait(100ms)) {
			isFound[event.handle.slot] = true;
			this->_reactor->change(pairs[event.handle.slot]->served.native(), event.handle, {});
		}
	}
	EXPECT_TRUE(std::ranges::all_of(isFound, std::identity{}));
}
