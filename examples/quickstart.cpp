/*
*  Copyright (C) 2020 Ivan Ryabov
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
#include "consoleLog.hpp"
#include "signals.hpp"

#include <apsio/server.hpp>
#include <kasofs/extras/ramfsDriver.hpp>
#include <solace/output_utils.hpp>

#include <iostream>
#include <memory>
#include <thread>

#include <unistd.h>  // getuid


/// Serve one in-memory file on a Unix socket until interrupted.
apsio::Result<void>
serve(Solace::StringView address) {
	auto endpoint = Solace::tryParseDialString(address);
	if (!endpoint)
		return endpoint.moveError();

	// The tree to serve
	auto const owner = kasofs::User{getuid(), getgid()};
	auto vfs = kasofs::Vfs{owner, kasofs::FilePermissions{0755}};
	auto ramFs = vfs.registerFilesystem<kasofs::RamFS>(1024 * 1024);  // Keeps up to 1 MiB of data
	if (!ramFs)
		return ramFs.moveError();

	auto written = vfs.mknode(vfs.rootId(), "hello.txt", *ramFs, kasofs::RamFS::kNodeType, owner)
		.then([&](kasofs::INode::Id id) { return vfs.open(owner, id, kasofs::Permissions::WRITE); })
		.then([](kasofs::File&& file) { return file.write(Solace::StringView{"Hello, 9P\n"}.view()); });
	if (!written)
		return written.moveError();

	// Who can attach: nobody, unless a rule says so. This one lets anyone on this host attach as themselves. The kernel
	// tells who that is, so it does not work for TCP. What they can do then depends on the permissions of the files.
	auto rules = Solace::makeArrayOf<apsio::Auth::Policy::ACL>(
		apsio::Auth::Policy::ACL{{"*", "*"}, std::make_unique<apsio::Auth::PeerCredentials>()});
	if (!rules)
		return rules.moveError();

	apsio::Server::Config config{};
	config.authPolicy = apsio::Auth::Policy{rules.moveResult()};
	config.newFileKind = apsio::Server::NodeKind{*ramFs, kasofs::RamFS::kNodeType};  // Clients can create files

	// The server is declared after the VFS, so it is destroyed, and closes the files in use, before the VFS is
	auto log = ConsoleLog{};
	auto maybeServer = apsio::Server::make(vfs, Solace::getSystemHeapMemoryManager(), {}, &log);
	if (!maybeServer)
		return maybeServer.moveError();
	auto const server = maybeServer.moveResult();
	if (auto listening = server->listen(*endpoint, Solace::mv(config)); !listening)
		return listening;

	auto const signals = Signals{SIGINT, SIGTERM};
	auto stopper = std::thread{[&]() {
		signals.wait();
		server->stop();
	}};

	std::cout << "Serving " << address << std::endl;
	server->run();  // Returns when the server was stopped
	stopper.join();

	return Solace::Ok();
}


int main(int argc, char const* const* argv) {
	if (argc != 2) {
		std::cerr << "Usage: " << argv[0] << " unix:<path>\n";
		return EXIT_FAILURE;
	}

	auto const served = serve(argv[1]);
	if (!served) {
		std::cerr << "Error: " << served.getError() << '\n';
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}
