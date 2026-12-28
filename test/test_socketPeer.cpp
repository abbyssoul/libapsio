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
 *	@file test/test_socketPeer.cpp
 *	@brief		What is known about the other end of a connection
 ******************************************************************************/
#include "socketPeer.hpp"  // Being tested

#include <asio/io_context.hpp>

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <utility>

using namespace apsio;


namespace {

/// The name that a server gives to a client of the given address, and what it should be. Empty without such an address.
std::pair<std::string, std::string>
nameOfClientFrom(asio::ip::address const& address, std::string const& expected) {
	auto iocontext = asio::io_context{};
	auto client	   = asio::ip::tcp::socket{iocontext};
	auto acceptor  = asio::ip::tcp::acceptor{iocontext};
	auto ec		   = asio::error_code{};
	auto const endpoint = asio::ip::tcp::endpoint{address, 0};
	acceptor.open(endpoint.protocol(), ec);
	if (ec || acceptor.bind(endpoint, ec) || acceptor.listen(1, ec)) {
		return {};
	}

	client.connect(acceptor.local_endpoint());
	auto server = acceptor.accept();
	return {std::string{impl::PeerName{server.native_handle()}.view()},
			expected + ':' + std::to_string(uint32_t{client.local_endpoint().port()})};
}

}  // anonymous namespace


TEST(TestSocketPeer, clientsHaveNames) {
	auto const [v4, expectedV4] = nameOfClientFrom(asio::ip::address_v4::loopback(), "127.0.0.1");
	EXPECT_FALSE(v4.empty());
	EXPECT_EQ(expectedV4, v4);

	auto const [v6, expectedV6] = nameOfClientFrom(asio::ip::address_v6::loopback(), "[::1]");
	EXPECT_EQ(expectedV6, v6);  // Both are empty on a host without IPv6
}


TEST(TestSocketPeer, othersHaveNone) {
	auto iocontext = asio::io_context{};
	auto unconnected = asio::ip::tcp::socket{iocontext, asio::ip::tcp::v4()};
	EXPECT_TRUE(impl::PeerName{unconnected.native_handle()}.view().empty());
	EXPECT_TRUE(impl::PeerName{}.view().empty());
}
