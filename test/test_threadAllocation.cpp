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
// The threads of the application have no memory left. What they were given to do still has to be answered.
#include "failAllocation.hpp"

#include <apsio/simpleServer.hpp>

#include <solace/utils.hpp>
#include <styxe/styxe.hpp>

#include <asio/local/stream_protocol.hpp>
#include <asio/post.hpp>
#include <asio/read.hpp>
#include <asio/thread_pool.hpp>
#include <asio/write.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>


using namespace Solace;


namespace {

constexpr uint32	  MessageSize = 1024 * 1024;
constexpr uint32	  LargeRead	  = 512 * 1024;  // Sent by a thread, if the server has one for that
constexpr uint32	  SmallRead	  = 100;
constexpr int		  Rounds	  = 20;
constexpr char const* FileName	  = "file";
kasofs::User const	  Owner{1, 1};


struct Content final : kasofs::SharedContent {
	kasofs::Result<size_type> read(size_type, MutableMemoryView dest) override { return Ok(size_type{dest.size()}); }
	kasofs::Result<size_type> write(size_type, MemoryView data) override { return Ok(size_type{data.size()}); }
	kasofs::Result<void>	  sync() override { return Ok(); }
};


/// All of its files can be used by other threads.
struct ContentFs final : kasofs::Filesystem {
	kasofs::FilePermissions defaultFilePermissions(NodeType) const noexcept override { return {0666}; }

	kasofs::Result<kasofs::INode> createNode(NodeType type, kasofs::User owner,
											 kasofs::FilePermissions perms) override {
		return Ok(kasofs::INode{type, owner, perms});
	}

	kasofs::Result<void>	destroyNode(kasofs::INode&) override { return Ok(); }
	kasofs::Result<OpenFID> open(kasofs::INode&, kasofs::Permissions) override { return Ok(OpenFID{0}); }
	kasofs::Result<void>	close(OpenFID, kasofs::INode&) override { return Ok(); }

	kasofs::Result<size_type> seek(OpenFID, kasofs::INode&, size_type offset, SeekDirection) override {
		return Ok(size_type{offset});
	}

	kasofs::Result<size_type> read(OpenFID, kasofs::INode&, size_type, MutableMemoryView) override {
		return makeError(GenericError::IO, "not by the thread of the server");
	}

	kasofs::Result<size_type> write(OpenFID, kasofs::INode&, size_type, MemoryView) override {
		return makeError(GenericError::IO, "not by the thread of the server");
	}

	kasofs::Result<std::shared_ptr<kasofs::SharedContent>> share(OpenFID) override {
		return kasofs::Result<std::shared_ptr<kasofs::SharedContent>>{types::okTag, std::make_shared<Content>()};
	}
};


struct AnyUser final : apsio::Auth::Strategy {
	apsio::Result<kasofs::User> authenticate(apsio::Auth::Claim const&) override { return Ok(kasofs::User{Owner}); }
};


/// Sends requests from a thread of its own, and only looks at the headers of the responses.
struct Client {
	explicit Client(std::string const& path) { _socket.connect(asio::local::stream_protocol::endpoint{path}); }

	template <typename Request>
	void post(Request const& request) {
		byte buffer[1024];
		auto stream	 = ByteWriter{wrapMemory(buffer)};
		auto message = styxe::RequestWriter{stream, ++_tag};
		message << request;
		if (!message.finish()) {
			throw std::runtime_error("request");
		}
		auto const data = stream.viewWritten();
		asio::write(_socket, asio::buffer(data.dataAddress(), data.size()));
	}

	/// Wait for a response that is not an error, and has at least as much data.
	void expect(size_t size = 0) {
		byte storage[styxe::headerSize()];  // NOLINT(runtime/arrays): that is constexpr
		asio::read(_socket, asio::buffer(storage));
		auto	   reader = ByteReader{wrapMemory(storage)};
		auto const header = styxe::parseMessageHeader(reader).unwrap();
		_payload.resize(header.payloadSize());
		asio::read(_socket, asio::buffer(_payload));
		if (header.type == styxe::messageCodeOf<styxe::_9P2000L::Response::LError>() || _payload.size() < size) {
			throw std::runtime_error("response of type " + std::to_string(int{header.type}));
		}
	}

private:
	asio::io_context					 _iocontext;
	asio::local::stream_protocol::socket _socket{_iocontext};
	std::vector<byte>					 _payload;
	styxe::Tag							 _tag{0};
};


void
useFile(std::string const& path) {
	auto client = Client{path};
	client.post(styxe::Request::Version{MessageSize, styxe::_9P2000L::kProtocolVersion});
	client.expect();
	client.post(styxe::_9P2000U::Request::Attach{{1, styxe::kNoFID, "any", ""}, styxe::_9P2000U::kNonUid});
	client.expect();

	byte storage[64];
	auto names	 = ByteWriter{wrapMemory(storage)};
	auto encoder = styxe::Encoder{names};
	encoder << StringView{FileName};
	client.post(styxe::Request::Walk{{1, 2}, styxe::WalkPath{1, names.viewWritten()}});
	client.expect();
	client.post(styxe::_9P2000L::Request::LOpen{2, 2});  // To read and write
	client.expect();

	for (int i = 0; i < Rounds; ++i) {
		client.post(styxe::Request::Read{2, 0, LargeRead});
		client.expect(LargeRead);

		// All at once. The sync has to wait for the write
		client.post(styxe::Request::Read{2, 0, SmallRead});
		client.post(styxe::Request::Write{{2, 0}, StringView{"data"}.view()});
		client.post(styxe::_9P2000L::Request::FSync{2, 0});
		client.expect();
		client.expect();
		client.expect();
	}
}


/// Serve one client, whose requests need the threads.
bool
serve(std::string const& path) {
	auto vfs	 = kasofs::Vfs{Owner, kasofs::FilePermissions{0755}};
	auto maybeFs = vfs.registerFilesystem<ContentFs>();
	auto rules =
		makeArrayOf<apsio::Auth::Policy::ACL>(apsio::Auth::Policy::ACL{{"*", "*"}, std::make_unique<AnyUser>()});
	if (!maybeFs || !rules || !vfs.mknode(vfs.rootId(), FileName, *maybeFs, 0, Owner, kasofs::FilePermissions{0666})) {
		return false;
	}

	asio::io_context	  iocontext;
	asio::thread_pool	  files{1};
	asio::thread_pool	  sends{1};
	auto				  server   = apsio::SimpleServer{iocontext, vfs, getSystemHeapMemoryManager(),
														 apsio::Workers{files.get_executor(), sends.get_executor()}};
	auto const			  address  = "unix:" + path;
	auto const			  endpoint = tryParseDialString(StringView{address.c_str()});
	apsio::Server::Config config{};
	config.authPolicy = apsio::Auth::Policy{rules.moveResult()};
	if (!endpoint || !server.listen(*endpoint, mv(config))) {
		return false;
	}

	for (auto* const pool : {&files, &sends}) {
		asio::post(*pool, []() { failAllocation = true; });
	}

	std::atomic<bool> isDone{false};
	std::atomic<bool> isServed{false};
	auto			  client = std::jthread{[&]() {
		try {
			useFile(path);
			isServed = true;
		} catch (std::exception const& e) { std::fprintf(stderr, "Client: %s\n", e.what()); }
		isDone = true;
	}};

	auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
	while (!isDone && std::chrono::steady_clock::now() < deadline) {
		iocontext.run_for(std::chrono::milliseconds{5});
		iocontext.restart();
	}
	server.terminate();  // Closes the connection, so that the client does not wait for ever
	iocontext.run_for(std::chrono::milliseconds{100});
	client.join();
	files.join();
	sends.join();

	return isServed;
}

}  // anonymous namespace


int
main() {
	char directory[] = "/tmp/apsio-test-XXXXXX";
	if (!::mkdtemp(directory)) {
		return EXIT_FAILURE;
	}

	auto const isServed = serve(std::string{directory} + "/socket");
	::rmdir(directory);

	return isServed ? EXIT_SUCCESS : EXIT_FAILURE;
}
