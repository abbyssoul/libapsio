/*
*  Copyright 2020 Ivan Ryabov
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
 *	@file test/test_server.cpp
 *	@brief		Test suit for apsio::Server
 ******************************************************************************/
#include <apsio/server.hpp>    // Class being tested.

#include "keepAlive.hpp"
#include "listener.hpp"
#include "recordedLog.hpp"
#include "tempDirectory.hpp"
#include "testServer.hpp"

#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>
#include <asio/local/datagram_protocol.hpp>
#include <asio/read.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <netinet/tcp.h>  // TCP_KEEPIDLE
#include <sys/socket.h>
#endif

using namespace Solace;
using namespace apsio;


namespace /*anonymous*/ {

/// Whether there is a file of any kind at the path. It is not followed: Windows can not open a socket as a file.
bool isPresent(std::string const& path) {
	return std::filesystem::exists(std::filesystem::symlink_status(path));
}


struct TestEndpoints : public ::testing::Test {

	void SetUp() override {
		_baseMem = _memManager.size();
	}

	void TearDown() override {
		EXPECT_EQ(_baseMem, _memManager.size());
	}

protected:
	DialString unixEndpoint(char const* name) {
		_path = _directory.file(name);
		return {kProtocolUnix, StringView{_path.c_str()}, {}};
	}

	TempDirectory		_directory;
	std::string			_path;
	TestLoop			_iocontext;
	kasofs::User		_owner{0, 0};
	kasofs::Vfs			_vfs{_owner, kasofs::FilePermissions{0666}};

	MemoryManager&		_memManager = getSystemHeapMemoryManager();

	MemoryManager::size_type _baseMem;
};

}  // anonymous namespace



TEST_F(TestEndpoints, listeningOnNoAddressFails) {
	auto server = TestServer{_iocontext, _vfs, _memManager};

	Server::Config config;

	DialString invalidEndpoint;
	auto const isListening = server.listen(invalidEndpoint, mv(config));
	EXPECT_TRUE(isListening.isError());
}


TEST_F(TestEndpoints, callingListenMoreThenOnceIsOk) {
	auto server = TestServer{_iocontext, _vfs, _memManager};

	EXPECT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isOk());
	EXPECT_TRUE(server.listen(DialString{kProtocolTCP, "127.0.0.1", "0"}, Server::Config{}).isOk());
}


TEST_F(TestEndpoints, emptyAuthPolicyDenyAll) {
	auto policy = Auth::Policy{};
	auto& strategy = policy.findAuthStrategyFor({"root", "somewhere"});
	EXPECT_TRUE(strategy.authenticate({"root", none, "somewhere", {}}).isError());
}


TEST_F(TestEndpoints, socketInUseIsNotTakenOver) {
	auto server = TestServer{_iocontext, _vfs, _memManager};
	auto maybeFirst = server.listen(unixEndpoint("socket"), Server::Config{});
	ASSERT_TRUE(maybeFirst.isOk());

	EXPECT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isError());

	// The first listener can still be reached
	asio::local::stream_protocol::socket client{_iocontext};
	asio::error_code ec;
	client.connect(asio::local::stream_protocol::endpoint{_directory.file("socket")}, ec);
	EXPECT_FALSE(ec) << ec.message();
}


TEST_F(TestEndpoints, existingFileIsNotRemoved) {
	auto const path = _directory.file("precious");
	std::ofstream{path} << "data";

	auto server = TestServer{_iocontext, _vfs, _memManager};
	EXPECT_TRUE(server.listen(unixEndpoint("precious"), Server::Config{}).isError());
	server.terminate();
	EXPECT_TRUE(std::filesystem::is_regular_file(path));
}


TEST_F(TestEndpoints, portOfStoppedServerCanBeUsedAgain) {
	auto const localhost = asio::ip::address_v4::loopback();
	uint16 port = 0;
	{
		asio::ip::tcp::acceptor stopped{_iocontext, {localhost, 0}};
		port = stopped.local_endpoint().port();
		asio::ip::tcp::socket client{_iocontext};
		client.connect({localhost, port});
		stopped.accept().close();  // Closing first makes the system remember the connection for a while

		char data;
		asio::error_code ec;
		client.read_some(asio::buffer(&data, 1), ec);
		ASSERT_EQ(asio::error::eof, ec);
	}

	auto const service = std::to_string(uint32{port});
	auto const endpoint = DialString{kProtocolTCP, "127.0.0.1", StringView{service.c_str()}};
	auto server = TestServer{_iocontext, _vfs, _memManager};
	auto maybeListener = server.listen(endpoint, Server::Config{});
	EXPECT_TRUE(maybeListener.isOk());

	// It is not shared with another server
	EXPECT_TRUE(server.listen(endpoint, Server::Config{}).isError());
}


TEST_F(TestEndpoints, endedServerRemovesItsSocket) {
	auto const path = _directory.file("socket");
	{
		auto server = TestServer{_iocontext, _vfs, _memManager};
		ASSERT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isOk());
		EXPECT_TRUE(isPresent(path));
		server.terminate();
		EXPECT_FALSE(isPresent(path));
		EXPECT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isError());
		EXPECT_FALSE(isPresent(path));
	}

	// The address can be used again. A file that takes the socket's place is not the server's to remove.
	auto server = TestServer{_iocontext, _vfs, _memManager};
	ASSERT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isOk());
	std::filesystem::rename(path, _directory.file("moved"));  // Keeps the inode, so that it can not be reused
	std::ofstream{path} << "data";
	server.terminate();
	EXPECT_TRUE(isPresent(path));
}


#ifndef _WIN32  // Sockets can not be inherited there

TEST_F(TestEndpoints, inheritedSocketIsUsed) {
	auto const path = _directory.file("inherited");
	auto inherited = asio::local::stream_protocol::acceptor{_iocontext, {path}};
	auto server = TestServer{_iocontext, _vfs, _memManager};
	Server::Config config;
	config.inheritedSocket = inherited.native_handle();
	auto maybeListener = server.listen(unixEndpoint("inherited"), mv(config));
	ASSERT_TRUE(maybeListener.isOk());

	std::vector<char> data;
	asio::local::stream_protocol::socket client{_iocontext};
	client.connect({path});
	client.shutdown(asio::socket_base::shutdown_send);  // The server closes the connection in return
	auto isEnded = false;
	asio::async_read(client, asio::dynamic_buffer(data), [&](asio::error_code const& ec, size_t) {
		isEnded = (ec == asio::error::eof);
	});
	for (int i = 0; i < 1000 && !isEnded; ++i) {
		_iocontext.run_one_for(std::chrono::milliseconds{10});
	}
	EXPECT_TRUE(isEnded);

	// The socket belongs to someone else, who can go on using it
	server.terminate();
	EXPECT_TRUE(isPresent(path));
	asio::error_code ec;
	asio::local::stream_protocol::socket{_iocontext}.connect({path}, ec);
	EXPECT_FALSE(ec) << ec.message();
}

#if defined(__linux__) && !defined(APSIO_ASIO_REACTOR)  // Asio does not tell of the end

TEST_F(TestEndpoints, inheritedSocketThatEndsIsNotTriedAllTheTime) {
	auto inherited = asio::local::stream_protocol::acceptor{_iocontext, {_directory.file("inherited")}};
	auto log = RecordedLog{};
	auto server = TestServer{_iocontext, _vfs, _memManager, {}, &log};
	Server::Config config;
	config.inheritedSocket = inherited.native_handle();
	auto maybeListener = server.listen(unixEndpoint("inherited"), mv(config));
	ASSERT_TRUE(maybeListener.isOk());

	// Whoever else has the socket can do this. The system reports it for as long as anybody asks
	ASSERT_EQ(0, ::shutdown(inherited.native_handle(), SHUT_RDWR));
	_iocontext.run_for(std::chrono::milliseconds{300});
	auto const errors = std::ranges::count_if(log.lines, [](auto const& line) { return line.first <= LogLevel::Warning; });
	EXPECT_LE(1, errors);
	EXPECT_GE(6, errors);  // After 10 ms, then 20 ms, and so on
}

#endif

TEST_F(TestEndpoints, inheritedSocketHasToListen) {
	auto server = TestServer{_iocontext, _vfs, _memManager};
	auto const isListening = [&](AtomValue protocol, int descriptor) {
		Server::Config config;
		config.inheritedSocket = descriptor;
		return server.listen(DialString{protocol, "127.0.0.1", "0"}, mv(config)).isOk();
	};

	asio::ip::tcp::acceptor tcp{_iocontext, {asio::ip::address_v4::loopback(), 0}};
	asio::local::stream_protocol::acceptor listening{_iocontext, {_directory.file("listening")}};
	asio::local::stream_protocol::acceptor bound{_iocontext, asio::local::stream_protocol{}};
	bound.bind({_directory.file("bound")});
	asio::local::datagram_protocol::socket datagram{_iocontext, {_directory.file("datagram")}};

	EXPECT_TRUE(isListening(kProtocolUnix, listening.native_handle()));
	EXPECT_FALSE(isListening(kProtocolUnix, bound.native_handle()));
	EXPECT_FALSE(isListening(kProtocolUnix, datagram.native_handle()));
	EXPECT_FALSE(isListening(kProtocolUnix, tcp.native_handle()));
	EXPECT_FALSE(isListening(kProtocolTCP, tcp.native_handle()));  // Not supported
	EXPECT_FALSE(isListening(kProtocolUnix, -1));
}

#endif  // _WIN32


TEST_F(TestEndpoints, invalidEndpointsFail) {
	auto server = TestServer{_iocontext, _vfs, _memManager};
	auto const isListening = [&server](DialString endpoint) {
		return server.listen(endpoint, Server::Config{}).isOk();
	};

	for (auto const port : {"", "x", "12x", " 12", "-1", "+1", "65536", "4294967296"}) {
		EXPECT_FALSE(isListening({kProtocolTCP, "127.0.0.1", port})) << port;
	}
	EXPECT_FALSE(isListening({kProtocolTCP, "", "0"}));
	EXPECT_FALSE(isListening({kProtocolTCP, "localhost", "0"}));  // Names are not resolved
	EXPECT_FALSE(isListening({kProtocolTCP, "[127.0.0.1]", "0"}));

	EXPECT_FALSE(isListening({kProtocolUnix, "", ""}));
	auto const longPath = "/tmp/" + std::string(200, 'x');
	EXPECT_FALSE(isListening({kProtocolUnix, StringView{longPath.c_str()}, ""}));
}


TEST_F(TestEndpoints, portIsParsedWithinItsView) {
	// The view ends before the text does
	auto const port = impl::parsePort(StringView{"56401", 4});
	ASSERT_TRUE(port.isOk());
	EXPECT_EQ(5640U, *port);
	EXPECT_EQ(65535U, *impl::parsePort("65535"));
}


TEST_F(TestEndpoints, messageSizeOutOfRangeFails) {
	auto server = TestServer{_iocontext, _vfs, _memManager};
	Server::Config config;
	config.maxMessageSize = Server::BaseConfig::MinMessageSize - 1;
	EXPECT_TRUE(server.listen(unixEndpoint("socket"), mv(config)).isError());

	config = Server::Config{};
	config.maxMessageSize = Server::BaseConfig::MaxMessageSize + 1;
	EXPECT_TRUE(server.listen(unixEndpoint("socket"), mv(config)).isError());
}


TEST_F(TestEndpoints, manyClientsCanWaitToBeAccepted) {
	auto server = TestServer{_iocontext, _vfs, _memManager};
	auto config = Server::Config{};
	config.maxConnections = 200;
	ASSERT_TRUE(server.listen(unixEndpoint("socket"), mv(config)).isOk());

	std::vector<asio::local::stream_protocol::socket> clients;
	for (int i = 0; i < 100; ++i) {  // The server does nothing meanwhile
		auto& client = clients.emplace_back(_iocontext);
		client.open();
		client.non_blocking(true);
		asio::error_code ec;
		client.connect(asio::local::stream_protocol::endpoint{_path}, ec);
		ASSERT_FALSE(ec) << i << ' ' << ec.message();
	}
}


TEST_F(TestEndpoints, goneClientsAreNoticed) {
	auto acceptor = asio::ip::tcp::acceptor{_iocontext, {asio::ip::address_v4::loopback(), 0}};
	auto client = asio::ip::tcp::socket{_iocontext};
	client.connect(acceptor.local_endpoint());
	auto accepted = acceptor.accept();
	impl::prepareRemoteConnection(accepted.native_handle());

	auto keepAlive = asio::socket_base::keep_alive{};
	accepted.get_option(keepAlive);
	EXPECT_TRUE(keepAlive.value());
#if defined(__linux__)
	auto const option = [&](int name) {
		int value = 0;
		socklen_t size = sizeof(value);
		return getsockopt(accepted.native_handle(), IPPROTO_TCP, name, &value, &size) == 0 ? value : -1;
	};
	EXPECT_EQ(impl::KeepAliveIdle, option(TCP_KEEPIDLE));
	EXPECT_EQ(impl::KeepAliveInterval, option(TCP_KEEPINTVL));
	EXPECT_EQ(impl::KeepAliveCount, option(TCP_KEEPCNT));
#endif
}


TEST_F(TestEndpoints, endedSessionsAreForgotten) {
	using Local = asio::local::stream_protocol;

	auto server = TestServer{_iocontext, _vfs, _memManager};
	auto config = Server::Config{};
	config.maxConnections = 2;
	ASSERT_TRUE(server.listen(unixEndpoint("socket"), mv(config)).isOk());

	for (int i = 0; i < 3; ++i) {  // There is a place for the next ones each time
		std::vector<Local::socket> clients;
		for (size_t count : {1, 2, 2}) {
			clients.emplace_back(_iocontext).connect({_path});
			_iocontext.run_for(std::chrono::milliseconds{20});
			EXPECT_EQ(count, server.takeStats().sessions) << i;
			EXPECT_EQ(count, server->clientCount());
		}

		clients.clear();
		_iocontext.run_for(std::chrono::milliseconds{20});
		EXPECT_EQ(0U, server.takeStats().sessions);
	}
}


/// Notes in which order tasks ran, and where.
struct Note final : public Task {
	Note(std::vector<int>& notes, int number) noexcept
		: _notes{notes}
		, _number{number}
	{}

	void run() noexcept override {
		_notes.push_back(_number);
		thread = std::this_thread::get_id();
	}

	std::thread::id		thread{};

private:
	std::vector<int>&	_notes;
	int					_number;
};


TEST_F(TestEndpoints, tasksRunInOrderOnTheThreadOfTheServer) {
	auto server = TestServer{_iocontext, _vfs, _memManager};
	std::vector<int> notes;
	auto first = Note{notes, 1};
	auto second = Note{notes, 2};
	auto third = Note{notes, 3};
	server->post(first);
	EXPECT_TRUE(notes.empty());
	auto other = std::thread{[&] {
		server->post(second);
		server->post(third);
	}};
	other.join();
	EXPECT_TRUE(server->turn(std::chrono::milliseconds{0}));
	EXPECT_EQ((std::vector{1, 2, 3}), notes);
	EXPECT_EQ(std::this_thread::get_id(), second.thread);

	server.terminate();
	server->post(first);
	EXPECT_FALSE(server->turn(std::chrono::milliseconds{0}));
	EXPECT_EQ(3U, notes.size());
}


/// Posts itself again.
struct Busy final : public Task {
	explicit Busy(Server& server) noexcept
		: _server{server}
	{}

	void run() noexcept override {
		count += 1;
		_server.post(*this);
	}

	int		count{0};

private:
	Server&	_server;
};


TEST_F(TestEndpoints, tasksDoNotKeepTheServerFromItsWork) {
	auto server = TestServer{_iocontext, _vfs, _memManager};
	ASSERT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isOk());
	auto busy = Busy{*server};
	server->post(busy);
	auto client = asio::local::stream_protocol::socket{_iocontext};
	client.connect({_path});
	_iocontext.run_for(std::chrono::milliseconds{20});
	EXPECT_LT(1, busy.count);
	EXPECT_EQ(1U, server.takeStats().sessions);
}


TEST_F(TestEndpoints, serverIsStoppedByAnotherThread) {
	for (int i = 0; i < 100; ++i) {
		auto maybeServer = Server::make(_vfs, _memManager);
		ASSERT_TRUE(maybeServer.isOk());
		auto const server = maybeServer.moveResult();
		ASSERT_TRUE(server->listen(unixEndpoint("socket"), Server::Config{}).isOk());
		auto client = asio::local::stream_protocol::socket{_iocontext};
		client.connect({_path});

		auto thread = std::thread{[&] { server->run(); }};
		if (i % 2 == 0) {
			std::this_thread::sleep_for(std::chrono::milliseconds{1});
		}
		server->stop();
		server->stop();
		thread.join();
		EXPECT_EQ(0U, server->takeStats().sessions);
		EXPECT_FALSE(isPresent(_path));
		server->run();  // It is over at once
	}
}


TEST_F(TestEndpoints, turnsWaitNoLongerThanToldTo) {
	using Clock = std::chrono::steady_clock;

	auto server = TestServer{_iocontext, _vfs, _memManager};
	auto const start = Clock::now();
	while (Clock::now() < start + std::chrono::milliseconds{30}) {
		EXPECT_TRUE(server->turn(std::chrono::milliseconds{30}));
	}
	EXPECT_GT(start + std::chrono::seconds{5}, Clock::now());
}
