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
/**
 * Serve a directory over TLS, or files kept in memory, to users who have a certificate. See docs/tls.md for how to make
 * certificates.
 */
#include "consoleLog.hpp"
#include "signals.hpp"
#include "threadPool.hpp"

#include <apsio/server.hpp>
#if defined(__linux__)
#include <kasofs/extras/hostDriver.hpp>
#endif
#include <kasofs/extras/ramfsDriver.hpp>
#include <solace/memoryManager.hpp>
#include <solace/output_utils.hpp>
#include <solace/posixErrorDomain.hpp>

#include <atomic>
#include <iostream>
#include <string>
#include <thread>

#include <sys/resource.h>  // setrlimit
#include <unistd.h>  // getuid


namespace {

/// Memory for messages of all clients: up to 16 MiB for each client, if it has many requests at a time.
constexpr Solace::MemoryManager::size_type MaxBufferMemory = 256 * 1024 * 1024;

/// Threads for the server, which starts none itself: some to wait for the disk, and some to encrypt what is large.
constexpr std::size_t MaxWaitingForDisk = 16;
constexpr std::size_t MaxSending = 2;


/// Allow as many open files as an administrator permits: each file that a client uses takes one or two.
void
allowManyFiles() {
	rlimit limit;
	if (getrlimit(RLIMIT_NOFILE, &limit) == 0) {
		limit.rlim_cur = limit.rlim_max;
		setrlimit(RLIMIT_NOFILE, &limit);
	}
}


/// Make a directory of this host appear as "files" in the root. Only the user who runs this program can use it.
apsio::Result<void>
mountDirectory([[maybe_unused]] kasofs::Vfs& vfs, [[maybe_unused]] char const* path) {
#if defined(__linux__)
	auto driver = kasofs::HostFS::make(path);
	if (!driver)
		return driver.moveError();

	return vfs.registerFilesystem(driver.moveResult())
			.then([&](kasofs::VfsId id) { return vfs.mount(vfs.rootId(), "files", id); })
			.then([](kasofs::INode::Id) {});
#else
	return makeError(Solace::SystemErrors::OPNOTSUPP, "serving a directory needs Linux");
#endif
}


/// Reads the certificates again. The thread of the server has to do that.
struct Reload final : public apsio::Task {
	explicit Reload(apsio::Server& toReload) noexcept
		: server{toReload} {}

	void run() noexcept override {
		std::cout << (server.reloadCredentials() ? "Certificates reloaded" : "Certificates NOT reloaded") << std::endl;
		isPosted = false;
	}

	apsio::Server&		server;
	std::atomic<bool>	isPosted{false};
};


apsio::Result<void>
serve(char const* address, std::string const& directory, char const* domain, char const* served) {
	auto endpoint = Solace::tryParseDialString(address);
	if (!endpoint)
		return endpoint.moveError();

	auto const owner = kasofs::User{getuid(), getgid()};
	auto vfs = kasofs::Vfs{owner, kasofs::FilePermissions{0755}};
	auto ramFs = vfs.registerFilesystem<kasofs::RamFS>(64 * 1024 * 1024);
	if (!ramFs)
		return ramFs.moveError();

	if (served) {
		if (auto mounted = mountDirectory(vfs, served); !mounted)
			return mounted.moveError();
	}

	auto rules = Solace::makeArrayOf<apsio::Auth::Policy::ACL>(
		apsio::Auth::Policy::ACL{{"*", "*"}, std::make_unique<apsio::Auth::CertificateUsers>()});
	if (!rules)
		return rules.moveError();

	apsio::TlsConfig tls{};
	tls.certificateChainFile = directory + "/server.crt";
	tls.privateKeyFile = directory + "/server.key";
	tls.userAuthoritiesFile = directory + "/users-ca.crt";
	tls.userDomain = domain;

	apsio::Server::Config config{};
	config.authPolicy = apsio::Auth::Policy{rules.moveResult()};
	config.newFileKind = apsio::Server::NodeKind{*ramFs, kasofs::RamFS::kNodeType};
	config.tls = Solace::mv(tls);
	config.maxFids = 64 * 1024;  // A client that caches keeps one for each file that it has seen

	auto log = ConsoleLog{};
	auto memory = Solace::MemoryManager{MaxBufferMemory};
	auto const signals = Signals{SIGINT, SIGTERM, SIGHUP};
	auto fileThreads = ThreadPool{MaxWaitingForDisk};
	auto sendThreads = ThreadPool{MaxSending};
	auto maybeServer = apsio::Server::make(vfs, memory, {.files = &fileThreads, .sends = &sendThreads}, &log);
	if (!maybeServer)
		return maybeServer.moveError();
	auto const server = maybeServer.moveResult();
	if (auto listening = server->listen(*endpoint, Solace::mv(config)); !listening)
		return listening;

	auto reload = Reload{*server};
	auto waiter = std::thread{[&]() {
		while (signals.wait() == SIGHUP) {	// After certificates were renewed or revoked
			if (!reload.isPosted.exchange(true)) {
				server->post(reload);
			}
		}
		server->stop();
	}};

	std::cout << "Serving " << address << std::endl;
	server->run();  // Returns when the server was stopped
	waiter.join();

	return Solace::Ok();
}

}  // anonymous namespace


int main(int argc, char const* const* argv) {
	if (argc != 4 && argc != 5) {
		std::cerr << "Usage: " << argv[0]
				  << " tls:<address>:<port> <directory with certificates> <domain of users> [<directory to serve>]\n";
		return EXIT_FAILURE;
	}

	allowManyFiles();
	auto const served = serve(argv[1], argv[2], argv[3], argc == 5 ? argv[4] : nullptr);
	if (!served) {
		std::cerr << "Error: " << served.getError() << '\n';
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}
