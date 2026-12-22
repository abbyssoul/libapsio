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
#include <apsio/simpleServer.hpp>    // Class being tested.

#include "asyncConnectionListener.hpp"
#include "tempDirectory.hpp"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>

using namespace Solace;
using namespace apsio;


namespace /*anonymous*/ {

struct TestServer: public ::testing::Test {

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
	asio::io_context	_iocontext;
	kasofs::User		_owner{0, 0};
	kasofs::Vfs			_vfs{_owner, kasofs::FilePermissions{0666}};

	MemoryManager&		_memManager = getSystemHeapMemoryManager();

	MemoryManager::size_type _baseMem;
};

}  // anonymous namespace



TEST_F(TestServer, listeningOnNoAddressFails) {
	auto server = SimpleServer{_iocontext, _vfs, _memManager};

	Server::Config config;

	DialString invalidEndpoint;
	auto maybeListeners = server.listen(invalidEndpoint, mv(config));
	EXPECT_TRUE(maybeListeners.isError());
}


TEST_F(TestServer, callingListenMoreThenOnceIsOk) {
	auto server = SimpleServer{_iocontext, _vfs, _memManager};

	EXPECT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isOk());
	EXPECT_TRUE(server.listen(DialString{kProtocolTCP, "127.0.0.1", "0"}, Server::Config{}).isOk());
}


TEST_F(TestServer, emptyAuthPolicyDenyAll) {
	auto server = SimpleServer{_iocontext, _vfs, _memManager};

	auto maybeListener = server.listen(unixEndpoint("socket"), Server::Config{});
	ASSERT_TRUE(maybeListener.isOk());
	auto& listener = *maybeListener;

	auto& policy = listener->authPolicy()->findAuthStrategyFor({"root", "somewhere"});
	EXPECT_TRUE(policy.authenticate({"root", none, "somewhere", {}}).isError());
}


TEST_F(TestServer, socketInUseIsNotTakenOver) {
	auto server = SimpleServer{_iocontext, _vfs, _memManager};
	auto maybeFirst = server.listen(unixEndpoint("socket"), Server::Config{});
	ASSERT_TRUE(maybeFirst.isOk());

	EXPECT_TRUE(server.listen(unixEndpoint("socket"), Server::Config{}).isError());

	// The first listener can still be reached
	asio::local::stream_protocol::socket client{_iocontext};
	asio::error_code ec;
	client.connect(asio::local::stream_protocol::endpoint{_directory.file("socket")}, ec);
	EXPECT_FALSE(ec) << ec.message();
}


TEST_F(TestServer, existingFileIsNotRemoved) {
	auto const path = _directory.file("precious");
	std::ofstream{path} << "data";

	auto server = SimpleServer{_iocontext, _vfs, _memManager};
	EXPECT_TRUE(server.listen(unixEndpoint("precious"), Server::Config{}).isError());
	server.terminate();
	EXPECT_TRUE(std::filesystem::is_regular_file(path));
}


TEST_F(TestServer, terminatedListenerRemovesItsSocket) {
	auto const path = _directory.file("socket");
	auto server = SimpleServer{_iocontext, _vfs, _memManager};
	{
		auto maybeListener = server.listen(unixEndpoint("socket"), Server::Config{});
		ASSERT_TRUE(maybeListener.isOk());
		EXPECT_TRUE(std::filesystem::exists(path));
		EXPECT_TRUE((*maybeListener)->terminate().isOk());
		EXPECT_FALSE(std::filesystem::exists(path));
	}

	// The address can be used again. A file that takes the socket's place is not the listener's to remove.
	auto maybeListener = server.listen(unixEndpoint("socket"), Server::Config{});
	ASSERT_TRUE(maybeListener.isOk());
	std::filesystem::rename(path, _directory.file("moved"));  // Keeps the inode, so that it can not be reused
	std::ofstream{path} << "data";
	EXPECT_TRUE((*maybeListener)->terminate().isOk());
	EXPECT_TRUE(std::filesystem::exists(path));
}


TEST_F(TestServer, invalidEndpointsFail) {
	auto server = SimpleServer{_iocontext, _vfs, _memManager};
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


TEST_F(TestServer, portIsParsedWithinItsView) {
	// The view ends before the text does
	auto const port = impl::parsePort(StringView{"56401", 4});
	ASSERT_TRUE(port.isOk());
	EXPECT_EQ(5640U, *port);
	EXPECT_EQ(65535U, *impl::parsePort("65535"));
}


TEST_F(TestServer, messageSizeOutOfRangeFails) {
	auto server = SimpleServer{_iocontext, _vfs, _memManager};
	Server::Config config;
	config.maxMessageSize = Server::BaseConfig::MinMessageSize - 1;
	EXPECT_TRUE(server.listen(unixEndpoint("socket"), mv(config)).isError());

	config = Server::Config{};
	config.maxMessageSize = Server::BaseConfig::MaxMessageSize + 1;
	EXPECT_TRUE(server.listen(unixEndpoint("socket"), mv(config)).isError());
}
