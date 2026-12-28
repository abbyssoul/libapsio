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
#include "smallServer.hpp"
#include "threadPool.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <initializer_list>
#include <memory>
#include <string>
#include <thread>

#include <unistd.h>


using namespace Solace;
using namespace smallServer;


namespace {

constexpr uint32	  LargeRead = 512 * 1024;  // Sent by a thread, if the server has one for that
constexpr uint32	  SmallRead = 100;
constexpr int		  Rounds	= 20;
constexpr char const* FileName	= "file";
kasofs::User const	  Owner{1, 1};


/// From then on, nothing can be allocated on the thread that does it.
struct FailAllocation final : public apsio::Task {
	void run() noexcept override { failAllocation = true; }
};


void
useFile(std::string const& path) {
	auto client = Client{path};
	client.open(FileName);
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

	auto files	  = ThreadPool{1};
	auto sends	  = ThreadPool{1};
	auto failures = std::array<FailAllocation, 2>{};
	auto maybeServer =
		apsio::Server::make(vfs, getSystemHeapMemoryManager(), apsio::Workers{.files = &files, .sends = &sends});
	if (!maybeServer) {
		return false;
	}
	auto const			  server   = maybeServer.moveResult();
	auto const			  address  = "unix:" + path;
	auto const			  endpoint = tryParseDialString(StringView{address.c_str()});
	apsio::Server::Config config{};
	config.authPolicy = apsio::Auth::Policy{rules.moveResult()};
	if (!endpoint || !server->listen(*endpoint, mv(config))) {
		return false;
	}

	files.execute(failures[0]);
	sends.execute(failures[1]);

	std::atomic<bool> isDone{false};
	std::atomic<bool> isServed{false};
	auto			  client = JoiningThread{std::thread{[&]() {
		try {
			useFile(path);
			isServed = true;
		} catch (std::exception const& e) { std::fprintf(stderr, "Client: %s\n", e.what()); }
		isDone = true;
	}}};

	auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{30};
	while (!isDone && std::chrono::steady_clock::now() < deadline) {
		server->turn(std::chrono::milliseconds{5});
	}
	server->stop();
	server->run();  // Closes the connection, so that the client does not wait for ever
	client.join();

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
