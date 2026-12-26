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

#include <apsio/simpleServer.hpp>
#include <kasofs/extras/ramfsDriver.hpp>
#include <solace/output_utils.hpp>

#include <asio/signal_set.hpp>

#include <csignal>
#include <iostream>
#include <memory>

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
	asio::io_context iocontext;
	auto log = ConsoleLog{};
	auto server = apsio::SimpleServer{iocontext, vfs, Solace::getSystemHeapMemoryManager(), {}, &log};
	auto listener = server.listen(*endpoint, Solace::mv(config));
	if (!listener)
		return listener.moveError();

	asio::signal_set stopSignals{iocontext, SIGINT, SIGTERM};
	stopSignals.async_wait([&server](asio::error_code const&, int) { server.terminate(); });

	std::cout << "Serving " << address << std::endl;
	iocontext.run();  // Returns when the server is terminated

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
