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
#include <apsio/simpleServer.hpp>

#include "consoleLog.hpp"
#include "regularFs.hpp"

#include <kasofs/extras/ramfsDriver.hpp>
#include <solace/posixErrorDomain.hpp>
#include <solace/output_utils.hpp>

#include <asio/signal_set.hpp>

#include <iostream>
#include <filesystem>  // C++17 filesystem for file name handling

#include <stdlib.h>
#include <unistd.h>  // getuid


using namespace Solace;
namespace fs = std::filesystem;

namespace /*anonymous*/ {

/// Print app usage
int
usage(const char* progname) {
	std::cout << "Usage: " << progname
			  << " [-h]"
			  << " [dial]"
			  << " <FILEs>..."
			  << std::endl;

	std::cout << "Start a mock 9P server on a given address\n\n"
			  << "Options: \n"
			  << "  -h  Display help and exit\n"
			  << "\n"
			  << "Arguments: \n"
			  << "  [dial]   Address to listen on, such as tcp:127.0.0.1:5640 or unix:/tmp/mock.sock\n"
			  << "  <Files>  List of files to serve, read-only\n"
			  << "\n"
			  << std::endl;

	return EXIT_FAILURE;
}


template <typename T>
int logAndExit(const char* message, T&& maybeResult) {
	if (maybeResult)
		return EXIT_SUCCESS;

	std::cerr << message
			  << ": "
			  << maybeResult.getError()
			  << ". terminating\n";

	return EXIT_FAILURE;
}


kasofs::User
getSystemUser() noexcept {
	return {getuid(), getgid()};
}


/**
 * Let users of this host in. On a Unix socket the kernel tells who a client is. Over a network nothing does: then any
 * client that names an account is believed, as this is a demo for trusted clients.
 */
apsio::Result<apsio::Auth::Policy>
configureAuthPolicy(DialString const& endpoint) {
	std::unique_ptr<apsio::Auth::Strategy> strategy;
	if (endpoint.protocol == kProtocolUnix) {
		strategy = std::make_unique<apsio::Auth::PeerCredentials>();
	} else {
		std::clog << "Warning: clients are not authenticated. Use this for trusted clients only\n";
		strategy = std::make_unique<apsio::Auth::TrustedLocalUsers>();
	}

	apsio::Auth::Policy::ACL acl{{"*", "*"}, mv(strategy)};

	auto maybePolicy = makeArrayOf<apsio::Auth::Policy::ACL>(mv(acl));
	if (!maybePolicy) {
		return maybePolicy.moveError();
	}

	return apsio::Result<apsio::Auth::Policy>{types::okTag, in_place, maybePolicy.moveResult()};
}


Solace::Result<void, Error>
mountFiles(kasofs::Vfs& vfs, kasofs::User user, int argc, char* const* argv) {
	auto maybeFsDriverId = vfs.registerFilesystem<RegularFS>();
	if (!maybeFsDriverId) {
		std::cerr << "[Internal]: Failed to register fs driver\n";
		return maybeFsDriverId.moveError();
	}

	auto fsId = *maybeFsDriverId;
	auto maybeFsDriver = vfs.findFs(fsId);
	if (!maybeFsDriver) {
		return makeError(GenericError::IO, "Failed to retrieve registered RegularFS driver.");
	}


	auto* fsDriver = static_cast<RegularFS*>(*maybeFsDriver);
	for (int i = 2; i < argc; ++i) {
		auto fileName = StringView{argv[i]};
		 fs::path filePath(argv[i]);
		 std::clog << "Mounting file: " << fileName;

		 if (!fs::exists(filePath)) {
			 std::clog << "[failure]\n";
			 std::cerr << "File " << filePath << " does not exist\n";
			 return makeError(GenericError::NOENT, "Faile does not exist");
		 }

		 if (!fs::is_regular_file(filePath)) {
			 std::clog << "[failure]\n";
			 std::cerr << "File " << filePath << " is not a regular file\n";
			 return makeError(GenericError::IO, "Not a regular file");
		 }

		 auto baseName = filePath.filename();
		 auto baseNameView = StringView{baseName.c_str()};
		 auto maybeNodeId = vfs.mknode(vfs.rootId(), baseNameView, fsId, 0, user);
		 if (!maybeNodeId) {
			 std::cerr << "[Internal]: Failed to register file\n";
			 return maybeNodeId.moveError();
		 }

		 auto maybeNode = vfs.nodeById(*maybeNodeId);
		 if (!maybeNode) {
			 return makeError(GenericError::IO, "Failed to bind a name");
		 }

		 auto& node = *maybeNode;
		 auto bound = fsDriver->bind(argv[i], node)
				 .then([&]() { return vfs.updateNode(*maybeNodeId, node); });
		 if (!bound) {
			 std::cerr << "[Internal]: Failed to bind filename: " << fileName << '\n';
			 return bound.moveError();
		 }

		 std::clog << "[ok]\n";
	}

	return Ok();
}


/// Size of all files that clients create together.
constexpr uint32 RamFsCapacity = 16 * 1024 * 1024;

/// Register the RAM fs driver and create a file with it. Returns the driver's id.
Solace::Result<kasofs::VfsId, Error>
mountRamFS(kasofs::Vfs& vfs, kasofs::User user) {
	auto maybeRamFsDriverId = vfs.registerFilesystem<kasofs::RamFS>(RamFsCapacity);
	if (!maybeRamFsDriverId) {
		std::cerr << "[Internal]: Failed to register RAM fs driver\n";
		return maybeRamFsDriverId.moveError();
	}

	// Create a couple of fake RAM fs files:
	auto const ramFsId = *maybeRamFsDriverId;
	auto maybeRamNodeId_1 = vfs.mknode(vfs.rootId(), "mock-1.ram", ramFsId, kasofs::RamFS::kNodeType, user);
	if (!maybeRamNodeId_1) {
		std::cerr << "[Internal]: Failed to create tmp ram file\n";
		return maybeRamNodeId_1.moveError();
	}

	// Write content for a fake file of ram FS:
	auto writeResult = vfs.open(user, *maybeRamNodeId_1, kasofs::Permissions::WRITE)
			.then([](kasofs::File&& file) {
				auto str = StringLiteral{"Hello, this is a fake file content\n"};
				return file.write(str.view());
			});

	if (!writeResult) {
		std::cerr << "[Internal]: Failed to write fake ramFS file\n";
		return writeResult.moveError();
	}

	return Ok(ramFsId);
}


/// Make a VFS with the files given on the command line. The id of its RAM fs driver is written to 'ramFsId'.
Solace::Result<kasofs::Vfs, Error>
makeVFS(int argc, char* const* argv, kasofs::VfsId& ramFsId) {
	auto currentUser = getSystemUser();
	auto maybeVfs = apsio::Result<kasofs::Vfs>{types::okTag, in_place, currentUser, kasofs::FilePermissions{0777}};
	auto& vfs = maybeVfs.unwrap();

	auto maybeMounted = mountFiles(vfs, currentUser, argc, argv)
			.then([&vfs, &currentUser]() { return mountRamFS(vfs, currentUser); });
	if (!maybeMounted)
		return maybeMounted.moveError();

	ramFsId = *maybeMounted;

	return maybeVfs;
}

apsio::Result<apsio::Server::Config>
configure(kasofs::VfsId ramFsId, DialString const& endpoint) {
	auto maybePolicy = configureAuthPolicy(endpoint);
	if (!maybePolicy) {
		return maybePolicy.moveError();
	}

	apsio::Server::Config config{};
	config.authPolicy = maybePolicy.moveResult();
	// Files that clients create are kept in RAM
	config.newFileKind = apsio::Server::NodeKind{ramFsId, kasofs::RamFS::kNodeType};
	config.logsMessages = true;

	return apsio::Result<apsio::Server::Config>{types::okTag, in_place, mv(config)};
}

}  // anonymous namespace


/**
 * A simple 9p server serving files specifed on a commad line.
 */
int main(int argc, char* const* argv) {
	if (argc < 2) {
		return usage(argv[0]);
	}

	// Attempt to parse a dialstring - address to listen for incoming connections for.
	auto maybeBind = tryParseDialString(argv[1]);
	if (!maybeBind) {
		return logAndExit("Error parsing dial-string", maybeBind);
	}

	asio::io_context iocontext;

	// Setup handlers of CTRL-C and kill signals
	asio::signal_set stopSignals{iocontext, SIGINT, SIGTERM};
	stopSignals.async_wait([&] (asio::error_code const& error, int signal_number) {
		if (error) {
			std::cerr << "Error waiting for a Signal: " << error.message() << std::endl;
			return;
		}

		std::clog << "Terminate signal " << signal_number << " received. stopping" << std::endl;
		iocontext.stop();
	});

	// Create a new vfs with mounted files
	kasofs::VfsId ramFsId{};
	auto maybeVfs = makeVFS(argc, argv, ramFsId);
	if (!maybeVfs) {
		return logAndExit("Create VFS", maybeVfs);
	}

	auto log = ConsoleLog{};
	auto mockServer = apsio::SimpleServer{iocontext, *maybeVfs, Solace::getSystemHeapMemoryManager(), {}, &log};
	auto maybeConfig = configure(ramFsId, *maybeBind);
	if (!maybeConfig) {
		return logAndExit("Error configuring the server", maybeConfig);
	}

	auto maybeListener = mockServer.listen(*maybeBind, maybeConfig.moveResult());
	if (!maybeListener) {
		return logAndExit("Error attempting to listen", maybeListener);
	}

	// Setup signale handlers of SIGHUP - makes server stop accepting new connections.
	asio::signal_set stopAcceptingSignals{iocontext, SIGHUP};
	stopAcceptingSignals.async_wait([&] (asio::error_code const& error, int signal_number) {
		if (error) {
			std::cerr << "Error waiting for a Signal: " << error.message() << std::endl;
			return;
		}

		std::clog << "Stop listening due to signal" << signal_number << std::endl;
		if (auto& listener = *maybeListener) {
			listener->terminate();
			listener.reset();
		}
	});

	std::clog << "Listening on: '" << *maybeBind << "'\n";
	iocontext.run();

	mockServer.terminate();  // Closes the files that clients have open, while the VFS still exists
	std::clog << "done\n";

	return EXIT_SUCCESS;
}
