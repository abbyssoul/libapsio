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
#include <type_traits>
#include <vector>


using namespace apsio::impl;
using namespace std::chrono_literals;


namespace {

TEST(TestHandle, isOneNumber) {
	auto const handle = Handle{Handle::Kind::Gateway, 0xabcdef, 0x12345678};
	EXPECT_EQ(0x01abcdef12345678U, handle.pack());
	EXPECT_EQ(handle, Handle::unpack(handle.pack()));
	EXPECT_EQ((Handle{Handle::Kind::Session, 0, 7}), Handle::unpack((Handle{Handle::Kind::Session, 1 << 24, 7}).pack()));
}


template <typename ReactorType>
struct TestReactor : public ::testing::Test, public ReactorType::Listener {
	using Tcp = asio::ip::tcp;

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
		auto maybeReactor = ReactorType::make(_iocontext, *this);
		ASSERT_TRUE(maybeReactor);
		_reactor = maybeReactor.moveResult();
	}

	void onEvents() override {
		++_calls;
		take();
	}

	void take() {
		for (auto const& event : _reactor->poll()) {
			_last = event;
			++_count;
		}
	}

	/// The first event within some time, if there is one.
	std::optional<Event> next(std::chrono::milliseconds time = 1s) {
		_last.reset();
		take();
		if (!_last && _reactor->arm()) {
			_iocontext.restart();
			_iocontext.run_one_for(time);
			while (!_last && _iocontext.poll_one() > 0) {}
		}
		if (!_last) {
			take();
		}
		return _last;
	}

	asio::io_context				_iocontext;
	std::unique_ptr<ReactorType>	_reactor;
	std::optional<Event>			_last{};
	int								_calls{0};
	int								_count{0};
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
constexpr auto Name = Handle{Handle::Kind::Session, 3, 5};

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

/// Windows does not treat them like those of TCP
TYPED_TEST(TestReactor, watchesUnixSockets) {
	using Local = asio::local::stream_protocol;
	auto const place = std::random_device{}();
	auto const path = (std::filesystem::temp_directory_path() / ("reactor-" + std::to_string(place))).string();
	auto acceptor = Local::acceptor{this->_iocontext, Local::endpoint{path}};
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
	this->_reactor->arm();
	this->_reactor->remove(pair.served.native());
	pair.served.close();
	EXPECT_FALSE(this->next(AMoment));
}

TYPED_TEST(TestReactor, callsOnceForEachArm) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	ASSERT_FALSE(this->_reactor->add(pair.served.native(), Name, {.read = true}));
	ASSERT_TRUE(this->_reactor->arm());
	asio::write(pair.client, asio::buffer("abc", 3));
	this->_iocontext.run_for(AMoment);
	EXPECT_EQ(1, this->_calls);
	EXPECT_EQ(1, this->_count);
}

TYPED_TEST(TestReactor, doesNotKeepTheContextWhenDisarmed) {
	if (this->_reactor->arm()) {
		this->_reactor->disarm();
	}
	EXPECT_LT(this->_iocontext.run_for(10s), 10U);
	EXPECT_TRUE(this->_iocontext.stopped());
	EXPECT_EQ(0, this->_calls);
}

TYPED_TEST(TestReactor, canBeArmedAgainAtOnce) {
	auto pair = typename TestFixture::Pair{this->_iocontext};
	ASSERT_FALSE(this->_reactor->add(pair.served.native(), Name, {.read = true}));
	this->_reactor->arm();
	this->_reactor->disarm();
	this->_reactor->arm();
	asio::write(pair.client, asio::buffer("abc", 3));
	this->_iocontext.run_for(AMoment);
	EXPECT_EQ(1, this->_calls);
}

TYPED_TEST(TestReactor, watchesManySockets) {
	std::vector<std::unique_ptr<typename TestFixture::Pair>> pairs;
	for (Solace::uint32 i = 0; i < 2 * TypeParam::MaxEvents; ++i) {
		auto& pair = *pairs.emplace_back(std::make_unique<typename TestFixture::Pair>(this->_iocontext));
		ASSERT_FALSE(this->_reactor->add(pair.served.native(), {Handle::Kind::Session, 0, i}, {.read = true}));
		asio::write(pair.client, asio::buffer("abc", 3));
	}

	auto isFound = std::array<bool, 2 * TypeParam::MaxEvents>{};
	for (int i = 0; i < 1000 && !std::ranges::all_of(isFound, std::identity{}); ++i) {
		this->_reactor->arm();
		this->_iocontext.restart();
		this->_iocontext.run_one_for(100ms);
		for (auto const& event : this->_reactor->poll()) {
			isFound[event.handle.slot] = true;
			this->_reactor->change(pairs[event.handle.slot]->served.native(), event.handle, {});
		}
		if (this->_last) {  // The listener was called
			isFound[this->_last->handle.slot] = true;
		}
	}
	EXPECT_TRUE(std::ranges::all_of(isFound, std::identity{}));
}
