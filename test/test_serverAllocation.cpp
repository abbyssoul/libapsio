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
/*
 * The thread of the server has no memory for a moment, or for a while. That may cost the client it works for its
 * connection, but no other client, and the server has to go on and to accept others.
 * Each allocation that serving a client takes fails in turn.
 */
#include "failAllocation.hpp"
#include "deviceFs.hpp"
#include "hostUser.hpp"
#include "smallServer.hpp"
#include "tempDirectory.hpp"
#include "threadPool.hpp"
#if defined(APSIO_WITH_TLS)
#include "testPki.hpp"
#endif

#if defined(__linux__)
#include <kasofs/extras/hostDriver.hpp>
#endif
#include <kasofs/extras/ramfsDriver.hpp>

#include <asio/ip/tcp.hpp>

#if defined(APSIO_WITH_TLS)
#include <openssl/ssl.h>
#endif

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>  // TCP_NODELAY
#include <sys/time.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>  // std::system
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <string>
#include <thread>


using namespace Solace;
using namespace smallServer;


namespace {

kasofs::User const Owner{1, 1};

/// Bit of the masks of getattr that asks to be told of changes.
constexpr uint64 WatchAttribute = uint64{1} << 63;


/// How clients reach the server.
enum class Route {
	Unix,
	Tls,  ///< Encrypted by the kernel, if it can
	TlsInProcess,  ///< Encrypted by the library
	Copied,  ///< TLS to a gateway, that copies messages to the Unix socket
	HandedOver  ///< TLS to a gateway, that hands the connection over, if the kernel can encrypt it
};

char const*
nameOf(Route route) noexcept {
	switch (route) {
	case Route::Unix: return "unix";
	case Route::Tls: return "tls";
	case Route::TlsInProcess: return "tls in the process";
	case Route::Copied: return "gateway that copies";
	case Route::HandedOver: return "gateway that hands over";
	}
	return "";
}


/// The user who runs the test, so that the files of the disk can be used.
struct AnyoneIsMe final : apsio::Auth::Strategy {
	apsio::Result<kasofs::User> authenticate(apsio::Auth::Claim const&) override { return Ok(currentIds()); }
};


#if defined(APSIO_WITH_TLS)

/// Files that a server needs for TLS, and what a client needs.
struct Certificates {
	explicit Certificates(TempDirectory const& directory) {
		config.certificateChainFile = directory.file("server.crt");
		config.privateKeyFile		= directory.file("server.key");
		config.userAuthoritiesFile	= directory.file("users.crt");
		config.userDomain			= "example.org";

		auto authority		  = pki::Spec{};
		authority.commonName  = "users";
		authority.isAuthority = true;
		auto const users	  = pki::issue(authority);
		auto server			  = pki::Spec{};
		server.usage		  = "serverAuth";
		auto client			  = pki::Spec{};
		client.emails		  = {accountName(getuid()).value_or("me") + "@example.org"};
		user				  = pki::issue(client, &users);
		pki::issue(server).writeTo(config.certificateChainFile, config.privateKeyFile);
		users.writeTo(config.userAuthoritiesFile, directory.file("users.key"));
	}

	apsio::TlsConfig config;
	pki::Identity	 user;
};


/// A client that does not care who the server is.
struct TlsClient final : Client {
	TlsClient(uint16 port, pki::Identity const& user)
		: Client{connect(port)}
		, _context{SSL_CTX_new(TLS_client_method())}
		, _ssl{(SSL_CTX_use_certificate(_context.get(), user.certificate.get()),
				SSL_CTX_use_PrivateKey(_context.get(), user.key.get()), SSL_new(_context.get()))} {
		SSL_set_fd(_ssl.get(), socket());
		errno = 0;
		if (SSL_connect(_ssl.get()) != 1) {
			throwIfTimedOut();
			throw std::runtime_error("handshake");
		}
	}

protected:
	ssize_t send(void const* data, size_t size) override {
		return SSL_write(_ssl.get(), data, static_cast<int>(size));
	}

	ssize_t receiveSome(void* dest, size_t size) override {
		errno				= 0;
		auto const received = SSL_read(_ssl.get(), dest, static_cast<int>(size));
		if (received <= 0) {
			throwIfTimedOut();
		}
		return received;
	}

private:
	static int connect(uint16 port) {
		auto const descriptor	= ::socket(AF_INET, SOCK_STREAM, 0);
		auto const timeout		= timeval{3, 0};
		auto	   address		= sockaddr_in{};
		address.sin_family		= AF_INET;
		address.sin_port		= htons(port);
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		auto const isOn			= 1;
		::setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
		::setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &isOn, sizeof(isOn));  // It takes a minute otherwise
		if (::connect(descriptor, reinterpret_cast<sockaddr const*>(&address), sizeof(address)) != 0) {
			::close(descriptor);
			throw std::runtime_error("connect");
		}
		return descriptor;
	}

	static void throwIfTimedOut() {
		if (errno == EAGAIN) {
			throw NoAnswer{"no answer"};
		}
	}

	std::unique_ptr<SSL_CTX, pki::Deleter<SSL_CTX_free>> _context;
	std::unique_ptr<SSL, pki::Deleter<SSL_free>>		 _ssl;
};

#endif  // APSIO_WITH_TLS


/// What all servers of the test use.
struct Environment {
	Environment() {
		std::filesystem::create_directory(directory.file("disk"));
		std::filesystem::create_directory(directory.file("sockets"));
		std::ofstream{notes} << std::string(600 * 1024, 'x');
	}

	TempDirectory directory;
	std::string	  notes{directory.file("disk") + "/notes"};
	std::string	  user{accountName(getuid()).value_or("me")};
#if defined(APSIO_WITH_TLS)
	Certificates certificates{directory};
#endif
};


/// Lines are formatted, also when there is no memory, but not kept: that would need some.
struct LengthOnly final : public apsio::LogSink {
	void write(apsio::LogLevel, StringView text) noexcept override { total += text.size(); }

	size_t total{0};
};


/// The server has to measure requests without allocating too.
struct CountOnly final : public apsio::MetricsSink {
	void onRequest(apsio::RequestReport const&) noexcept override { total += 1; }
	void onHandshake(std::chrono::nanoseconds) noexcept override { total += 1; }
	void onClient(apsio::ClientEvent) noexcept override { total += 1; }

	size_t total{0};
};


/// A server on a thread of its own.
struct TestServer {
	TestServer(Environment& environment, Route route)
		: _environment{environment}
		, _route{route}
		, _path{environment.directory.file("sockets") + '/' + environment.user} {}

	bool start() {
		auto maybeFs = _vfs.registerFilesystem<ContentFs>();
		_ram		 = _vfs.registerFilesystem<kasofs::RamFS>(1024 * 1024).unwrap();
		if (!maybeFs || !_vfs.mknode(_vfs.rootId(), "file", *maybeFs, 0, Owner, kasofs::FilePermissions{0666})) {
			return false;
		}
		auto maybeDevices = _vfs.registerFilesystem<deviceFs::DeviceFs>(_device);
		if (!maybeDevices
			|| !_vfs.mknode(_vfs.rootId(), "device", *maybeDevices, 1, Owner, kasofs::FilePermissions{0666})) {
			return false;
		}
#if defined(__linux__)
		auto maybeDisk = kasofs::HostFS::make(StringView{_environment.directory.file("disk").c_str()});
		auto maybeId   = _vfs.registerFilesystem(maybeDisk.moveResult());
		if (!maybeId || !_vfs.mount(_vfs.rootId(), "disk", *maybeId)) {
			return false;
		}
#endif
		if (!listen()) {
			return false;
		}

		_thread = JoiningThread{std::thread{[this]() {
			try {
				_server->run();
			} catch (std::exception const&) {
				failAllocation	  = false;
				failingAllocation = 0;
				hasFailed		  = true;
				_server->stop();
				_server->run();	 // So that the clients do not wait
			}
			_hasEnded = true;
		}}};
		return true;
	}

	std::unique_ptr<Client> connect() {
#if defined(APSIO_WITH_TLS)
		if (_route != Route::Unix) {
			return std::make_unique<TlsClient>(_port, _environment.certificates.user);
		}
#endif
		return std::make_unique<Client>(_path);
	}

	/// Have an allocation of the server fail.
	void fail(unsigned number, bool fromThereOn) {
		onThread([=]() {
			failingAllocation = number;
			failsFromThereOn  = fromThereOn;
		});
	}

	/// @return Whether the allocation that had to fail was reached.
	bool stopFailing() {
		auto isReached = true;
		onThread([&]() {
			isReached		  = (failingAllocation == 0);
			failAllocation	  = false;
			failingAllocation = 0;
		});
		return isReached;
	}

	void reloadCredentials() {
		onThread([this]() { _server->reloadCredentials(); });
	}

	/// End all sessions, and refuse one more client meanwhile.
	void shedClients() {
		onThread([this]() {
			_server->refuseClients(true);
			_server->shedClients(1000);
		});
		try {
			connect()->open("file");
		} catch (std::exception const&) {
			// It is refused
		}
		onThread([this]() { _server->refuseClients(false); });
	}

	/// End the server. False if something keeps it busy.
	bool stop() {
		_server->stop();
		for (int i = 0; i < 300 && !_hasEnded; ++i) {
			std::this_thread::sleep_for(std::chrono::milliseconds{10});
		}
		if (!_hasEnded) {  // Nothing can be freed while it works
			std::printf("%s: the server does not end\n", nameOf(_route));
			std::fflush(stdout);
			std::_Exit(EXIT_FAILURE);
		}
		_thread.join();
		return true;
	}

	Environment const& environment() const noexcept { return _environment; }

	deviceFs::Device& device() noexcept { return *_device; }

	std::atomic<bool> hasFailed{false};

private:
	bool listenAt(std::string const& address, apsio::Server::Config&& config) {
		auto rules =
			makeArrayOf<apsio::Auth::Policy::ACL>(apsio::Auth::Policy::ACL{{"*", "*"}, std::make_unique<AnyoneIsMe>()});
		config.authPolicy	  = apsio::Auth::Policy{rules.moveResult()};
		config.newFileKind	  = apsio::Server::NodeKind{_ram, kasofs::RamFS::kNodeType};
		config.maxConnections = 2;  // So that a connection that is not cleaned up keeps others out
		return _server->listen(tryParseDialString(StringView{address.c_str()}).unwrap(), mv(config)).isOk();
	}

	bool listen() {
		auto maybeServer = apsio::Server::make(_vfs, getSystemHeapMemoryManager(),
											   apsio::Workers{.files = &_files, .sends = &_sends}, &_log, &_metrics);
		if (!maybeServer) {
			return false;
		}
		_server = maybeServer.moveResult();

		if (_route == Route::Unix || _route == Route::Copied || _route == Route::HandedOver) {
			auto config = apsio::Server::Config{};
#if defined(__linux__)
			if (_route == Route::HandedOver) {
				config.gatewayUid = uint32{getuid()};
			}
#endif
			if (!listenAt("unix:" + _path, mv(config))) {
				return false;
			}
		}
#if defined(APSIO_WITH_TLS)
		for (int i = 0; i < 20 && _route != Route::Unix && _port == 0; ++i) {
			// The port that the system chooses is not reported, so take one that was free a moment ago
			auto	   iocontext = asio::io_context{};
			auto	   probe = asio::ip::tcp::acceptor{iocontext, {asio::ip::address_v4::loopback(), 0}};
			auto const port	 = probe.local_endpoint().port();
			probe.close();

			auto config			  = apsio::Server::Config{};
			auto tls			  = _environment.certificates.config;
			tls.usesKernel		  = (_route != Route::TlsInProcess);
			config.tls			  = mv(tls);
			auto const isGateway  = (_route == Route::Copied || _route == Route::HandedOver);
			config.forwardTo	  = isGateway ? _environment.directory.file("sockets") : std::string{};
			if (listenAt("tls:127.0.0.1:" + std::to_string(uint32{port}), mv(config))) {
				_port = port;
			}
		}
#endif
		return _route == Route::Unix || _port != 0;
	}

	template <typename Function>
	struct Posted final : public apsio::Task {
		explicit Posted(Function& function) noexcept
			: _function{function} {}

		void run() noexcept override {
			_function();
			isDone.set_value();
		}

		std::promise<void> isDone{};

	private:
		Function& _function;
	};

	/// Do something on the thread of the server, and wait for it. Nothing is allocated there for that.
	template <typename Function>
	void onThread(Function&& function) {
		if (hasFailed) {
			return;
		}
		auto task	= Posted{function};
		auto isDone = task.isDone.get_future();
		_server->post(task);
		while (!_hasEnded && isDone.wait_for(std::chrono::milliseconds{10}) != std::future_status::ready) {}
	}

	Environment&		_environment;
	Route				_route;
	std::string			_path;
	uint16				_port{0};
	kasofs::VfsId		_ram{0};
	kasofs::Vfs			_vfs{Owner, kasofs::FilePermissions{0777}};
	LengthOnly			_log;
	std::shared_ptr<deviceFs::Device>	_device{std::make_shared<deviceFs::Device>()};
	CountOnly			_metrics;
	ThreadPool			_files{1};
	ThreadPool			_sends{1};
	std::atomic<bool>	_hasEnded{false};
	std::unique_ptr<apsio::Server>	_server;
	JoiningThread									   _thread;
};


/// Do what the server leaves to other threads as it can wait for the disk. An earlier try can have left files behind.
void
changeNames(Client& client, styxe::Fid directory) {
	constexpr styxe::Fid File = 20;
	auto const call = [&client](auto const& request) {
		client.post(request);
		client.receive();
	};

	call(styxe::Request::Walk{{directory, File}, {}});
	call(styxe::_9P2000L::Request::LCreate{File, "a new file with a name that is not short", 2, 0666, 1});
	call(styxe::_9P2000L::Request::MkDir{directory, "a new directory with a name that is not short", 0777, 0});
	call(styxe::_9P2000L::Request::RenameAt{directory, "a new file with a name that is not short",
											directory, "another name that is not short either"});
	call(styxe::_9P2000L::Request::Rename{File, directory, "and yet another one that is not short"});
	call(styxe::_9P2000L::Request::UnlinkAt{directory, "a new directory with a name that is not short", 0x200});
	call(styxe::Request::Remove{File});
}


/// Watch a file of the disk, which another program changes, and read it.
void
useDisk(Client& client, std::string const& notes) {
	constexpr styxe::Fid Disk = 10;
	constexpr styxe::Fid File = 11;
	constexpr styxe::Fid News = 12;

	client.postWalk(1, News, "/changes");
	auto isGood = client.receive() >= 0;
	client.postWalk(1, Disk, "disk");
	isGood = client.receive() >= 0 && isGood;
	client.postWalk(Disk, File, "notes");
	isGood = client.receive() >= 0 && isGood;
	client.post(styxe::_9P2000L::Request::GetAttr{File, 0x7ff | WatchAttribute});
	isGood = client.receive() >= 8 && isGood;
	if (!isGood) {
		return;
	}

	if ((client.payload()[7] & 0x80) != 0) {  // Not every file system can tell of changes
		client.post(styxe::Request::Read{News, 0, 4096});
		if (std::system(("touch '" + notes + "'").c_str()) == 0) {
			client.receive();
		}
	}

	client.post(styxe::_9P2000L::Request::LOpen{File, 0});
	client.receive();
	client.post(styxe::Request::Read{File, 0, 512 * 1024});
	client.receive();
	// The server keeps them when the connection ends, and gives them back to the next client, as it has the same name
	for (uint32 const flags : {4U | 2U | 8U, 4U}) {
		client.post(styxe::_9P2000L::Request::Lock{File, styxe::_9P2000L::LockType::WriteLock, flags, 0, 10, 1, "me"});
		client.receive();
	}

	// Another process waits for a lock, and gives up. When it waits again, the lock is released
	auto const waiting = styxe::_9P2000L::Request::Lock{File, styxe::_9P2000L::LockType::WriteLock,		   1, 20, 10,
														2,	  "another name of a client that is not short"};
	client.post(styxe::_9P2000L::Request::Lock{File, styxe::_9P2000L::LockType::WriteLock, 0, 20, 10, 1, "me"});
	client.receive();
	auto const tag = client.post(waiting);
	client.post(styxe::Request::Flush{tag});
	client.receive();
	client.receive();
	client.post(waiting);
	client.post(styxe::_9P2000L::Request::Lock{File, styxe::_9P2000L::LockType::Unlock, 0, 20, 10, 1, "me"});
	client.receive();
	client.receive();
	changeNames(client, Disk);
}


/// Wait for a file without a thread, with each way for that to end.
void
useDevice(Client& client, deviceFs::Device& device) {
	constexpr styxe::Fid Device = 30;
	client.postWalk(1, Device, "device");
	client.receive();
	client.post(styxe::_9P2000L::Request::LOpen{Device, 2});
	if (client.receive() < 0) {
		return;
	}

	device.complete(1000);  // Of earlier tries
	auto const read = styxe::Request::Read{Device, 0, 100};
	auto const write = styxe::Request::Write{{Device, 0}, StringView{"x"}.view()};
	auto const sync = styxe::_9P2000L::Request::FSync{Device, 0};
	client.post(read);
	device.arrive("data");
	client.receive();

	// The sync is held until the write is done, and waits then
	auto const syncTag = (client.post(write), client.post(sync));
	client.receive();
	client.post(styxe::Request::Flush{syncTag});
	client.receive();
	client.receive();
	client.post(sync);
	device.complete(1000);
	client.receive();

	client.post(read);
	client.post(styxe::Request::Clunk{Device});
	client.receive();
	client.receive();
}


/// Use most of what allocates. Any request can be refused, and the connection can be closed.
void
useServer(TestServer& server) {
	auto const connection = server.connect();
	auto&	   client	  = *connection;
	auto const call		  = [&client](auto const& request) {
		client.post(request);
		client.receive();
	};

	call(styxe::Request::Version{1024 * 1024, "9P2000.L+changes+creations"});
	call(styxe::_9P2000U::Request::Attach{{1, styxe::kNoFID, "any", ""}, styxe::_9P2000U::kNonUid});
	// The server remembers what the last client has made, which had the same name for its connection
	client.postWalk(1, 1, "/connection/0123456789abcdef0123456789abcdef/0123456789abcdef0123456789abcdee");
	client.receive();
	client.postWalk(1, 21, "/made/0123456789abcdef0123456789abcdef/1/a new file with a name that is not short");
	client.receive();
	client.postWalk(1, 2, "file");
	client.receive();
	call(styxe::_9P2000L::Request::LOpen{2, 2});
	call(styxe::Request::Read{2, 0, 512 * 1024});

	// More than it works on at once
	for (int i = 0; i < 4; ++i) {
		client.post(styxe::Request::Read{2, 0, 100});
		client.post(styxe::Request::Write{{2, 0}, StringView{"data"}.view()});
		client.post(styxe::_9P2000L::Request::FSync{2, 0});
	}
	for (int i = 0; i < 4 * 3; ++i) {
		client.receive();
	}

	call(styxe::Request::Walk{{1, 3}, {}});
	call(styxe::_9P2000L::Request::LCreate{3, "new", 2, 0666, 1});
	call(styxe::Request::Write{{3, 0}, StringView{"some text"}.view()});
	call(styxe::_9P2000L::Request::GetAttr{3, 0x7ff});
	call(styxe::Request::Walk{{1, 4}, {}});
	call(styxe::_9P2000L::Request::LOpen{4, 0});
	call(styxe::_9P2000L::Request::ReadDir{4, 0, 4096});
	call(styxe::Request::Clunk{4});
	call(styxe::Request::Remove{3});
	useDevice(client, server.device());
#if defined(__linux__)
	useDisk(client, server.environment().notes);
#endif
}


/// @return What is wrong with a server that has memory again, or nothing.
std::string
findProblem(TestServer& server) {
	if (server.hasFailed) {
		return "an exception has ended the server";
	}

	auto problem = std::string{};
	for (int i = 0; i < 100; ++i) {  // The server has yet to notice that the client is gone
		try {
			server.connect()->open("file");
			return {};
		} catch (std::exception const& e) { problem = std::string{"a new client: "} + e.what(); }
		std::this_thread::sleep_for(std::chrono::milliseconds{5});
	}
	return problem;
}


/// Let one allocation fail while a client is served. @return What went wrong, or nothing.
std::string
checkServing(TestServer& server, Client& bystander, unsigned number, bool fromThereOn, bool& isReached) {
	server.fail(number, fromThereOn);
	auto isAnswered = true;
	try {
		useServer(server);
	} catch (NoAnswer const&) { isAnswered = false; } catch (std::exception const&) {
		// The server may end this connection
	}
	isReached = server.stopFailing();

	if (!isAnswered && !server.hasFailed) {
		return "the client has got no answer";
	}
	try {
		if (!server.hasFailed) {
			bystander.post(styxe::Request::Read{2, 0, 100});
			bystander.expect(100);
		}
	} catch (std::exception const& e) { return std::string{"another client: "} + e.what(); }

	return findProblem(server);
}


/// Let one allocation fail while the certificates are read again. That can end sessions, as nobody knows if they may
/// go on.
/// @return What went wrong, or nothing.
std::string
checkReload(TestServer& server, Client&, unsigned number, bool fromThereOn, bool& isReached) {
	server.fail(number, fromThereOn);
	server.reloadCredentials();
	isReached = server.stopFailing();

	return findProblem(server);
}


/// Let one allocation fail while all clients are closed, as when the system has no memory left.
/// @return What went wrong, or nothing.
std::string
checkShedding(TestServer& server, Client&, unsigned number, bool fromThereOn, bool& isReached) {
	auto const client = server.connect();
	client->open("file");
	client->post(styxe::Request::Read{2, 0, 512 * 1024});
	server.fail(number, fromThereOn);
	server.shedClients();
	isReached = server.stopFailing();

	return findProblem(server);
}


using Check = std::string (*)(TestServer&, Client&, unsigned, bool, bool&);

/// @return Number of problems.
unsigned
checkAll(Environment& environment, Route route, char const* what, Check check, bool fromThereOn) {
	auto problems  = 0U;
	auto isReached = true;
	auto number	   = 0U;
	while (isReached) {
		auto server = TestServer{environment, route};
		if (!server.start()) {
			std::printf("%s: can not listen\n", nameOf(route));
			return problems + 1;
		}
		auto bystander = server.connect();
		bystander->open("file");

		auto problem = std::string{};
		while (isReached && problem.empty()) {
			number += 1;
			problem = check(server, *bystander, number, fromThereOn, isReached);
		}
		if (!server.stop() && problem.empty()) {
			problem = "the server does not end";
		}
		if (!problem.empty()) {
			std::printf("Allocation %u%s: %s\n", number, fromThereOn ? " and all after it" : "", problem.c_str());
			std::fflush(stdout);
			problems += 1;
		}
	}
	std::printf("%s, %s: %u allocations%s, %u problems\n", nameOf(route), what, number - 1,
				fromThereOn ? " and all after each" : "", problems);
	std::fflush(stdout);

	return problems;
}

}  // anonymous namespace


int
main() {
	std::signal(SIGPIPE, SIG_IGN);  // OpenSSL may write to a connection that the server has closed

	auto environment = Environment{};
	auto problems	 = 0U;
	for (auto const fromThereOn : {false, true}) {
		problems += checkAll(environment, Route::Unix, "serving", checkServing, fromThereOn);
#if defined(APSIO_WITH_TLS)
		for (auto const route : {Route::Tls, Route::TlsInProcess, Route::Copied, Route::HandedOver}) {
			problems += checkAll(environment, route, "serving", checkServing, fromThereOn);
		}
		for (auto const route : {Route::Tls, Route::Copied}) {
			problems += checkAll(environment, route, "reloading", checkReload, fromThereOn);
			problems += checkAll(environment, route, "shedding", checkShedding, fromThereOn);
		}
#endif
	}

	return problems == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
