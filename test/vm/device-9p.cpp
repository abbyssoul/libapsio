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
 * A server with a device whose files have to be waited for, for test/vm/waits.py
 *	@file		test/vm/device-9p.cpp
 ******************************************************************************/
#include <apsio/server.hpp>

#include "consoleLog.hpp"
#include "deviceFs.hpp"
#include "signals.hpp"
#include "threadPool.hpp"

#include <kasofs/extras/ramfsDriver.hpp>
#include <solace/output_utils.hpp>

#include <chrono>
#include <cstdlib>  // std::_Exit
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <thread>

#include <unistd.h>  // getuid


using namespace Solace;

namespace /*anonymous*/ {

constexpr auto FileThreads	= 4;
constexpr auto PollInterval = std::chrono::milliseconds{5};


/// Waits on a thread of the server, as drivers had to before they could say that a request has to wait.
struct BlockingContent final : public kasofs::SharedContent {
	explicit BlockingContent(std::shared_ptr<deviceFs::Device> target)
		: device{mv(target)}
		, files{device} {}

	kasofs::Result<size_type>
	read(size_type offset, MutableMemoryView dest) override {
		for (;;) {
			auto maybeSize = files.readAtOnce(kasofs::Filesystem::OpenFID{1}, offset, dest);
			if (!maybeSize) {
				return maybeSize.moveError();
			}
			if (*maybeSize) {
				return kasofs::Result<size_type>{types::okTag, **maybeSize};
			}
			std::this_thread::sleep_for(PollInterval);
		}
	}

	kasofs::Result<size_type>
	write(size_type, MemoryView src) override {
		device->accept();
		return kasofs::Result<size_type>{types::okTag, src.size()};
	}

	kasofs::Result<void>
	sync() override {
		while (device->unfinished() > 0) {
			std::this_thread::sleep_for(PollInterval);
		}
		return Ok();
	}

	std::shared_ptr<deviceFs::Device> device;
	deviceFs::DeviceFs				  files;
};


class BlockingFs final : public deviceFs::DeviceFs {
public:
	explicit BlockingFs(std::shared_ptr<deviceFs::Device> device)
		: DeviceFs{device}
		, _device{mv(device)} {}

	kasofs::Result<std::shared_ptr<kasofs::SharedContent>>
	share(OpenFID) override {
		return kasofs::Result<std::shared_ptr<kasofs::SharedContent>>{types::okTag,
																	  std::make_shared<BlockingContent>(_device)};
	}

	kasofs::Result<std::unique_ptr<kasofs::FileWait>>
	wait(OpenFID, kasofs::WaitKind) override {
		return kasofs::Result<std::unique_ptr<kasofs::FileWait>>{types::okTag, nullptr};
	}

private:
	std::shared_ptr<deviceFs::Device> _device;
};


/**
 * For Linux, which asks again after an answer that was shorter than the program wanted, and gives the program nothing until
 * then. So that one gets the end of the file. The next read of the program begins at the same offset, and waits.
 */
class RecordFs final : public deviceFs::DeviceFs {
public:
	using DeviceFs::DeviceFs;

	kasofs::Result<OpenFID>
	open(kasofs::INode&, kasofs::Permissions) override {
		auto const fid = OpenFID{++_lastFid};
		_ends[fid]	   = none;
		return kasofs::Result<OpenFID>{types::okTag, fid};
	}

	kasofs::Result<void>
	close(OpenFID fid, kasofs::INode&) override {
		_ends.erase(fid);
		return Ok();
	}

	kasofs::Result<Optional<size_type>>
	readAtOnce(OpenFID fid, size_type offset, MutableMemoryView dest) override {
		auto&	   end	   = _ends[fid];
		auto const isAgain = end && *end == offset;
		end				   = none;
		if (isAgain) {
			return kasofs::Result<Optional<size_type>>{types::okTag, Optional<size_type>{size_type{0}}};
		}

		auto maybeSize = DeviceFs::readAtOnce(fid, offset, dest);
		if (maybeSize && *maybeSize && **maybeSize > 0 && **maybeSize < dest.size()) {
			end = Optional<size_type>{offset + **maybeSize};
		}
		return maybeSize;
	}

private:
	OpenFID										_lastFid{0};
	std::map<OpenFID, Optional<size_type>>	_ends{};
};


/// Do what the lines of the standard input say, and answer each with a line.
void
obey(deviceFs::Device& device) {
	for (auto line = std::string{}; std::getline(std::cin, line);) {
		auto const space = line.find(' ');
		auto const name	 = line.substr(0, space);
		auto const value = space == std::string::npos ? std::string{} : line.substr(space + 1);
		if (name == "arrive") {
			device.arrive(value + '\n');
		} else if (name == "complete") {
			device.complete(std::stoull(value));
		} else if (name == "remove") {
			device.remove();
		} else if (name != "waiting") {
			std::cout << "unknown" << std::endl;
			continue;
		}
		std::cout << device.waiting() << std::endl;
	}
}


int
fail(char const* what, Error const& error) {
	std::cerr << what << ": " << error << '\n';
	return EXIT_FAILURE;
}

}  // anonymous namespace


int
main(int argc, char* const* argv) {
	auto const mode = argc == 3 ? std::string_view{argv[2]} : std::string_view{};
	if (mode != "waits" && mode != "records" && mode != "threads") {
		std::cerr << "Usage: " << argv[0] << " <dial> waits|records|threads\n";
		return EXIT_FAILURE;
	}
	auto const maybeAddress = tryParseDialString(argv[1]);
	if (!maybeAddress) {
		return fail("address", maybeAddress.getError());
	}

	auto const signals = Signals{SIGTERM};
	auto const device  = std::make_shared<deviceFs::Device>();
	auto const owner   = kasofs::User{getuid(), getgid()};
	auto	   vfs	   = kasofs::Vfs{owner, kasofs::FilePermissions{0755}};
	auto const driver  = mode == "threads"	 ? vfs.registerFilesystem<BlockingFs>(device)
						 : mode == "records" ? vfs.registerFilesystem<RecordFs>(device)
											 : vfs.registerFilesystem<deviceFs::DeviceFs>(device);
	auto const memory  = vfs.registerFilesystem<kasofs::RamFS>(4096);
	if (!driver || !memory) {
		return fail("driver", (driver ? memory : driver).getError());
	}
	auto const file	 = vfs.mknode(vfs.rootId(), "device", *driver, deviceFs::DeviceFs::Type, owner);
	auto const plain = vfs.mknode(vfs.rootId(), "plain", *memory, kasofs::RamFS::kNodeType, owner);
	if (!file || !plain) {
		return fail("file", (file ? plain : file).getError());
	}

	auto log	 = ConsoleLog{};
	auto threads = ThreadPool{FileThreads};
	auto maybeServer =
			apsio::Server::make(vfs, getSystemHeapMemoryManager(), apsio::Workers{.files = &threads}, &log);
	if (!maybeServer) {
		return fail("server", maybeServer.getError());
	}
	auto const server = maybeServer.moveResult();

	auto maybeAcl = makeArrayOf<apsio::Auth::Policy::ACL>(
			apsio::Auth::Policy::ACL{{"*", "*"}, std::make_unique<apsio::Auth::PeerCredentials>()});
	if (!maybeAcl) {
		return fail("policy", maybeAcl.getError());
	}
	auto config		  = apsio::Server::Config{};
	config.authPolicy = apsio::Auth::Policy{maybeAcl.moveResult()};
	if (auto const listening = server->listen(*maybeAddress, mv(config)); !listening) {
		return fail("listen", listening.getError());
	}

	std::thread{[device]() { obey(*device); }}.detach();
	auto stopper = std::thread{[&]() {
		signals.wait();
		server->stop();
	}};
	std::cout << "listening" << std::endl;
	server->run();
	stopper.join();
	std::cout << "ended" << std::endl;
	std::_Exit(EXIT_SUCCESS);  // The other thread has the lock of the standard input, which exit would wait for
}
