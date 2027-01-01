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
 * apsio Unit Test Suit
 *	@file test/test_tls.cpp
 *	@brief		TLS endpoints: who is let in by a certificate, end to end over TCP
 ******************************************************************************/
#include <apsio/server.hpp>    // Class being tested.

#include "asio_utils.hpp"
#include "buffers.hpp"
#include "gatewaySession.hpp"
#include "handOver.hpp"
#include "pipes.hpp"
#include "hostUser.hpp"
#include "recordedLog.hpp"
#include "recordedMetrics.hpp"
#include "sendGate.hpp"
#include "shard.hpp"
#include "tempDirectory.hpp"
#include "testPki.hpp"
#include "testServer.hpp"
#include "threadPool.hpp"
#include "tlsRecords.hpp"

#if defined(__linux__)
#include <kasofs/extras/hostDriver.hpp>
#endif
#include <kasofs/extras/ramfsDriver.hpp>
#include <styxe/styxe.hpp>

#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>
#include <asio/read.hpp>
#include <asio/ssl.hpp>
#include <asio/write.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstring>  // memcpy
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

#if defined(__GLIBC__)
#include <malloc.h>  // mallinfo2
#endif
#if defined(__linux__)
#include <netinet/tcp.h>  // TCP_ULP, TCP_MAXSEG
#include <sys/socket.h>
#include <unistd.h>  // getuid
#endif


using namespace Solace;
using namespace apsio;


namespace /*anonymous*/ {

constexpr styxe::Fid RootFid = 1;
constexpr styxe::size_type LargeMessage = 1024 * 1024;

/// In the log.
constexpr char const* KernelBegins = "TLS: the kernel encrypts from now on";

StringView
asView(std::string const& text) {
	return {text.data(), static_cast<StringView::size_type>(text.size())};
}

/// An account of this host that is not root.
std::string
userAccount() {
	auto const account = currentUser();
	return account && account->ids.uid != 0 ? account->name : "daemon";
}


#ifdef _WIN32

/// Accounts for a host where the library finds none, so that these tests can do without: "root" and userAccount().
Optional<kasofs::User>
accountOf(StringView name) {
	if (name == StringView{"root"}) {
		return kasofs::User{0, 0};
	}
	return (name == asView(userAccount())) ? Optional<kasofs::User>{kasofs::User{1000, 1000}} : none;
}

/// Decides as Auth::CertificateUsers does.
struct CertificateUsers final : public Auth::Strategy {
	using Root = Auth::CertificateUsers::Root;

	explicit CertificateUsers(Root root = Root::Refused) : _root{root} {}

	apsio::Result<kasofs::User>
	authenticate(Auth::Claim const& claim) override {
		auto const account = accountOf(claim.uname);
		if (!account || !(claim.peer.certificateUser == claim.uname) ||
			((*account).uid == 0 && _root != Root::Allowed)) {
			return makeError(GenericError::ACCES, "auth");
		}
		return Ok(kasofs::User{*account});
	}

private:
	Root	_root;
};

/// Stands for Auth::PeerCredentials, as the system does not tell who a peer is: accepts userAccount() only.
struct SocketUsers final : public Auth::Strategy {
	apsio::Result<kasofs::User>
	authenticate(Auth::Claim const& claim) override {
		auto const account = accountOf(claim.uname);
		if (!account || (*account).uid == 0) {
			return makeError(GenericError::ACCES, "auth");
		}
		return Ok(kasofs::User{*account});
	}
};

#else

using CertificateUsers = Auth::CertificateUsers;
using SocketUsers = Auth::PeerCredentials;

#endif  // _WIN32


/// How far a client gets.
enum class Outcome {
	NoSession,  //!< The connection was closed before any 9P
	Refused,
	Attached
};

std::ostream& operator<< (std::ostream& ostr, Outcome outcome) {
	char const* const names[] = {"NoSession", "Refused", "Attached"};
	return ostr << names[static_cast<int>(outcome)];
}


/// Run the server until something has happened. False if it did not in time.
bool
runUntil(TestLoop& iocontext, std::function<bool()> const& isDone,
		 std::chrono::milliseconds timeout = std::chrono::seconds{5}) {
	auto const giveUpAt = std::chrono::steady_clock::now() + timeout;
	while (!isDone()) {
		if (std::chrono::steady_clock::now() > giveUpAt) {
			return false;
		}
		iocontext.restart();
		iocontext.run_one_for(std::chrono::milliseconds{5});
	}
	return true;
}


/// Run an operation to its end. None if it did not end in time: then it can still end later, so it owns its result.
template <typename Operation>
std::optional<asio::error_code>
outcomeOf(TestLoop& iocontext, Operation&& start) {
	auto const outcome = std::make_shared<std::optional<asio::error_code>>();
	start([outcome](asio::error_code const& ec, auto...) { *outcome = ec; });
	runUntil(iocontext, [&] { return outcome->has_value(); });
	return *outcome;
}


/// Run an operation to its end. True if it succeeded.
template <typename Operation>
bool
succeeds(TestLoop& iocontext, Operation&& start) {
	auto const outcome = outcomeOf(iocontext, start);
	return outcome && !*outcome;
}


/// A 9P client over TLS, on the thread of the server.
struct TlsClient {
	TlsClient(TestLoop& iocontext, uint16 port, std::string const& authorities, pki::Identity const* identity,
			  X509* intermediate = nullptr, int maxVersion = TLS1_3_VERSION, size_t padding = 0,
			  Optional<int> segmentSize = none)
		: _iocontext{iocontext}
		, _context{asio::ssl::context::tls_client}
	{
		_context.load_verify_file(authorities);
		_context.set_verify_mode(asio::ssl::verify_peer);
		SSL_CTX_set_max_proto_version(_context.native_handle(), maxVersion);
		SSL_CTX_set_block_padding(_context.native_handle(), padding);
		if (identity) {
			SSL_CTX_use_certificate(_context.native_handle(), identity->certificate.get());
			SSL_CTX_use_PrivateKey(_context.native_handle(), identity->key.get());
			if (intermediate) {
				SSL_CTX_add1_chain_cert(_context.native_handle(), intermediate);
			}
		}

		_stream.emplace(_iocontext, _context);
		_stream->next_layer().open(asio::ip::tcp::v4());
#ifndef _WIN32
		if (segmentSize) {
			setsockopt(_stream->next_layer().native_handle(), IPPROTO_TCP, TCP_MAXSEG, &*segmentSize, sizeof(int));
		}
#endif
		_stream->next_layer().connect({asio::ip::address_v4::loopback(), port});

		_isOpen = succeeds(_iocontext, [&](auto handler) {
			_stream->async_handshake(asio::ssl::stream_base::client, handler);
		});
	}

	/// Send a request. Its response is in 'payload'.
	/// @return Type of the response, or 0 if the connection was closed.
	template <typename Request>
	byte call(Request const& request) {
		if (!_isOpen) {
			return 0;
		}

		auto writer = ByteWriter{wrapMemory(_buffer.data(), _buffer.size())};
		auto messageWriter = styxe::RequestWriter{writer, 1};
		messageWriter << request;
		auto rest = writer.viewWritten();
		while (!rest.empty()) {
			auto const part = rest.slice(0, std::min(rest.size(), recordSize));
			if (!send(part)) {
				return 0;
			}
			rest = rest.slice(part.size(), rest.size());
		}

		return receiveResponse();
	}

	/// Wait for a response, which is in 'payload' then.
	/// @return Its type, or 0 if the connection was closed.
	byte receiveResponse() {
		if (!receive(styxe::headerSize())) {
			return 0;
		}

		uint32 size = 0;
		memcpy(&size, _buffer.data(), sizeof(size));
		auto const type = _buffer[4];
		memcpy(&_tag, _buffer.data() + 5, sizeof(_tag));
		payloadSize = size - styxe::headerSize();

		return receive(payloadSize) ? type : byte{0};
	}

	Outcome attach(std::string const& uname, styxe::size_type messageSize = 8192, StringView tree = "") {
		auto const version = call(styxe::Request::Version{messageSize, styxe::kProtocolVersion});
		if (version != styxe::messageCodeOf<styxe::Response::Version>()) {
			return Outcome::NoSession;
		}

		auto const response = call(styxe::Request::Attach{RootFid, styxe::kNoFID, asView(uname), tree});
		return response == styxe::messageCodeOf<styxe::Response::Attach>()
				? Outcome::Attached
				: response == styxe::messageCodeOf<styxe::Response::Error>() ? Outcome::Refused : Outcome::NoSession;
	}

	/// Open a file of the root as fid 2.
	bool open(StringView name, styxe::OpenMode mode = styxe::OpenMode::READ) {
		byte pathBuffer[64];
		auto pathWriter = ByteWriter{wrapMemory(pathBuffer)};
		auto encoder = styxe::Encoder{pathWriter};
		encoder << name;
		auto const path = styxe::WalkPath{1, pathWriter.viewWritten()};
		return call(styxe::Request::Walk{{RootFid, 2}, path}) == styxe::messageCodeOf<styxe::Response::Walk>() &&
			   call(styxe::Request::Open{2, mode}) == styxe::messageCodeOf<styxe::Response::Open>();
	}

	/// Send bytes as they are.
	bool send(MemoryView data) {
		return succeeds(_iocontext, [&](auto handler) { asio::async_write(*_stream, asio_buffer(data), handler); });
	}

	void disconnect() { _stream->next_layer().close(); }

	/// Drop all that has arrived.
	void discardReceived() {
		asio::error_code ec;
		_stream->next_layer().non_blocking(true, ec);
		std::vector<char> ignored(1024 * 1024);
		while (!ec) {
			_stream->next_layer().read_some(asio::buffer(ignored), ec);
		}
	}

	bool isAlive() {
		return call(styxe::Request::Stat{RootFid}) == styxe::messageCodeOf<styxe::Response::Stat>();
	}

	SSL* ssl() { return _stream->native_handle(); }
	auto& stream() { return *_stream; }
	byte const* payload() const { return _buffer.data(); }
	styxe::Tag tag() const { return _tag; }	 //!< Of the last response

	styxe::size_type payloadSize{0};
	MemoryView::size_type recordSize{16 * 1024};  //!< Of data in each TLS record of a request, without padding

private:
	bool receive(size_t size) {
		_isOpen = succeeds(_iocontext, [&](auto handler) {
			asio::async_read(*_stream, asio::buffer(_buffer.data(), size), handler);
		});
		return _isOpen;
	}

	TestLoop&										_iocontext;
	asio::ssl::context										_context;
	std::optional<asio::ssl::stream<asio::ip::tcp::socket>>	_stream;
	std::vector<byte>										_buffer = std::vector<byte>(LargeMessage + 1024);
	bool													_isOpen{false};
	styxe::Tag												_tag{0};
};


struct TestTls : public ::testing::Test {
	/// @param sendsOnThreads Whether the server has other threads to send large responses.
	explicit TestTls(bool sendsOnThreads = false, MemoryManager& memory = getSystemHeapMemoryManager())
		: _apsio{_iocontext, _vfs, memory,
				 Workers{&_threads, sendsOnThreads ? &_threads : nullptr},
				 &_log, &_metrics}
	{}

	void SetUp() override {
		_server.writeTo(file("server.crt"), file("server.key"));
		_authority.writeTo(file("users.crt"), file("users.key"));
		_serverAuthority.writeTo(file("ca.crt"), file("ca.key"));

		_tls.certificateChainFile = file("server.crt");
		_tls.privateKeyFile = file("server.key");
		_tls.userAuthoritiesFile = file("users.crt");
		_tls.userDomain = "example.org";
	}

	void TearDown() override {
		_apsio.terminate();
	}

	apsio::Result<void>
	tryListen(StringView port = "0") {
		auto maybeRules = makeArrayOf<Auth::Policy::ACL>(Auth::Policy::ACL{{"*", "*"}, mv(_strategy)});
		_strategy = std::make_unique<CertificateUsers>();

		auto config = Server::Config{};
		static_cast<Server::BaseConfig&>(config) = _config;
		config.authPolicy = Auth::Policy{maybeRules.moveResult()};
		config.tls = TlsConfig{_tls};
		config.forwardTo = _forwardTo;
		return _apsio.listen(DialString{kProtocolTLS, "127.0.0.1", port}, mv(config));
	}

	/// Listen on a free port.
	void listen() {
		// The port that the OS chooses is not reported, so take one that was free a moment ago
		for (int i = 0; i < 20 && !_isListening; ++i) {
			auto probe = asio::ip::tcp::acceptor{_iocontext, {asio::ip::address_v4::loopback(), 0}};
			_port = probe.local_endpoint().port();
			probe.close();

			auto const port = std::to_string(uint32{_port});
			_isListening = tryListen(asView(port)).isOk();
		}
		ASSERT_TRUE(_isListening);
	}

	TlsClient connect(pki::Identity const* identity, X509* intermediate = nullptr, int maxVersion = TLS1_3_VERSION) {
		return TlsClient{_iocontext, _port, file("ca.crt"), identity, intermediate, maxVersion};
	}

	Outcome attachWith(pki::Identity const& identity, std::string const& uname) {
		return connect(&identity).attach(uname);
	}

	pki::Spec userSpec(std::string const& user) const {
		auto spec = pki::Spec{};
		spec.emails = {user + "@example.org"};
		return spec;
	}

	pki::Identity issueFor(std::string const& user) const { return pki::issue(userSpec(user), &_authority); }

	std::string file(char const* name) const { return _directory.file(name); }

	void expectLargeMessagesAreServed();
	void leaveWhileServed(TlsClient& client);

	static pki::Identity makeAuthority(char const* name) {
		auto spec = pki::Spec{};
		spec.commonName = name;
		spec.isAuthority = true;
		return pki::issue(spec);
	}

	static pki::Identity makeServer(pki::Identity const& authority) {
		auto spec = pki::Spec{};
		spec.commonName = "server";
		spec.usage = "serverAuth";
		return pki::issue(spec, &authority);
	}

	TempDirectory		_directory;
	std::string			_me{userAccount()};
	pki::Identity		_authority{makeAuthority("users")};
	pki::Identity		_serverAuthority{makeAuthority("servers")};
	pki::Identity		_server{makeServer(_serverAuthority)};

	RecordedLog			_log;
	RecordedMetrics		_metrics;
	TestLoop			_iocontext;
	kasofs::Vfs			_vfs{kasofs::User{0, 0}, kasofs::FilePermissions{0777}};
	ThreadPool			_threads{4};
	TestServer			_apsio;

	TlsConfig							_tls;
	std::string							_forwardTo;
	Server::BaseConfig					_config;
	std::unique_ptr<Auth::Strategy>		_strategy{std::make_unique<CertificateUsers>()};
	bool								_isListening{false};
	uint16								_port{0};
};

}  // anonymous namespace


//----------------------------------------------------------------------------------------------------------------------
// Certificates issued by an authority
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestTls, certificateIsForItsUserOnly) {
	listen();
	auto const mine = issueFor(_me);
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
	EXPECT_EQ(Outcome::Refused, attachWith(mine, "root"));
	EXPECT_EQ(Outcome::Refused, attachWith(mine, ""));

	// A certificate for someone without an account
	EXPECT_EQ(Outcome::Refused, attachWith(issueFor("nosuchuser"), "nosuchuser"));
	EXPECT_EQ(Outcome::Refused, attachWith(issueFor("nosuchuser"), _me));
}

TEST_F(TestTls, logTellsWhyClientsAreRefused) {
	listen();
	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));
	EXPECT_TRUE(_log.has(LogLevel::Info, "TLS: connection of '" + std::string{_me} + "'"));
	EXPECT_TRUE(_log.has(LogLevel::Info, "certificate of '" + std::string{_me} + "'"));

	EXPECT_EQ(Outcome::Refused, attachWith(issueFor("nosuchuser"), _me));
	EXPECT_TRUE(_log.has(LogLevel::Warning, "Attach denied: user '" + std::string{_me} + "' resource '"));

	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(userSpec(_me)), _me));
	EXPECT_TRUE(_log.has(LogLevel::Warning, "TLS: certificate refused: "));

	// Lines are found by the address of the client, whatever they are about
	for (auto const* const about : {"TLS: connection of", "Attach allowed", "Attach denied", "Session error"}) {
		auto const line = std::ranges::find_if(_log.lines,
											   [&](auto const& each) { return each.second.contains(about); });
		ASSERT_NE(_log.lines.end(), line) << about;
		EXPECT_TRUE(line->second.starts_with("127.0.0.1:")) << line->second;
	}
#if defined(__linux__)  // Elsewhere OpenSSL does not know the socket
	EXPECT_FALSE(std::ranges::any_of(_log.lines, [](auto const& line) { return line.second.starts_with("TLS: "); }));
#endif
}

TEST_F(TestTls, handshakesAreReported) {
	listen();
	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));
	ASSERT_EQ(1U, _metrics.handshakes.size());
	EXPECT_GT(_metrics.handshakes[0].count(), 0);
	EXPECT_LT(_metrics.handshakes[0], std::chrono::seconds{10});
	EXPECT_EQ(0, _metrics.count(ClientEvent::HandshakeFailed));

	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(userSpec(_me)), _me));
	EXPECT_EQ(1U, _metrics.handshakes.size());
	EXPECT_EQ(1, _metrics.count(ClientEvent::HandshakeFailed));
	EXPECT_EQ(2, _metrics.count(ClientEvent::Connected));
	EXPECT_EQ(0, _metrics.count(ClientEvent::Failed));  // It is counted once
}

TEST_F(TestTls, rootNeedsPermission) {
	listen();
	EXPECT_EQ(Outcome::Refused, attachWith(issueFor("root"), "root"));

	_isListening = false;  // This one, to another port, has its own rules
	_strategy = std::make_unique<CertificateUsers>(CertificateUsers::Root::Allowed);
	listen();
	EXPECT_EQ(Outcome::Attached, attachWith(issueFor("root"), "root"));
}

TEST_F(TestTls, badCertificatesGetNoSession) {
	listen();
	EXPECT_EQ(Outcome::NoSession, connect(nullptr).attach(_me));

	auto const otherAuthority = makeAuthority("users");  // The same name, but another key
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(userSpec(_me), &otherAuthority), _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(userSpec(_me), &_serverAuthority), _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(userSpec(_me)), _me));  // Signed by itself

	auto expired = userSpec(_me);
	expired.validUntil = -60;
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(expired, &_authority), _me));

	auto future = userSpec(_me);
	future.validFrom = 60 * 60;
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(future, &_authority), _me));

	auto forServers = userSpec(_me);
	forServers.usage = "serverAuth";
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(forServers, &_authority), _me));

	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));  // The server goes on
}

TEST_F(TestTls, certificateMustNameOneUserOfTheDomain) {
	listen();
	auto const attachAs = [this](std::vector<std::string> const& emails) {
		auto spec = pki::Spec{};
		spec.commonName = _me;  // Never looked at
		spec.emails = emails;
		return attachWith(pki::issue(spec, &_authority), _me);
	};

	EXPECT_EQ(Outcome::Attached, attachAs({_me + "@EXAMPLE.org"}));

	EXPECT_EQ(Outcome::NoSession, attachAs({}));
	EXPECT_EQ(Outcome::NoSession, attachAs({_me + "@example.com"}));
	EXPECT_EQ(Outcome::NoSession, attachAs({_me + "@sub.example.org"}));
	EXPECT_EQ(Outcome::NoSession, attachAs({_me}));
	EXPECT_EQ(Outcome::NoSession, attachAs({"@example.org"}));
	EXPECT_EQ(Outcome::NoSession, attachAs({_me + "@example.com@example.org"}));
	EXPECT_EQ(Outcome::NoSession, attachAs({_me + std::string("\0x", 2) + "@example.org"}));  // Not cut to a valid name
	EXPECT_EQ(Outcome::NoSession, attachAs({_me + "@example.org", "root@example.org"}));
	EXPECT_EQ(Outcome::NoSession, attachAs({"root@example.com", _me + "@example.org"}));
}

TEST_F(TestTls, intermediateAuthorityIsAccepted) {
	listen();
	auto spec = pki::Spec{};
	spec.commonName = "department";
	spec.isAuthority = true;
	auto const department = pki::issue(spec, &_authority);
	auto const mine = pki::issue(userSpec(_me), &department);

	EXPECT_EQ(Outcome::Attached, connect(&mine, department.certificate.get()).attach(_me));
	EXPECT_EQ(Outcome::NoSession, connect(&mine).attach(_me));

	// A user can not issue certificates
	auto const user = issueFor(_me);
	auto const forged = pki::issue(userSpec("root"), &user);
	EXPECT_EQ(Outcome::NoSession, connect(&forged, user.certificate.get()).attach("root"));
}


//----------------------------------------------------------------------------------------------------------------------
// Listed keys
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestTls, listedKeyNeedsNoAuthority) {
	auto expired = pki::Spec{};
	expired.validUntil = -60;
	auto const mine = pki::issue(expired);
	auto const other = pki::issue(pki::Spec{});
	std::ofstream{file("keys")} << "# Users without an authority\n\n" << mine.keyDigest() << "\t" << _me << " # laptop\n";

	_tls.userAuthoritiesFile.clear();
	_tls.userDomain.clear();
	_tls.pinnedKeysFile = file("keys");
	listen();

	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
	EXPECT_EQ(Outcome::Refused, attachWith(mine, "root"));
	EXPECT_EQ(Outcome::NoSession, attachWith(other, _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(issueFor(_me), _me));  // No authority is trusted
}

TEST_F(TestTls, listedKeysAndAuthoritiesWorkTogether) {
	auto const mine = pki::issue(pki::Spec{});
	std::ofstream{file("keys")} << mine.keyDigest() << ' ' << _me;  // No newline at the end
	_tls.pinnedKeysFile = file("keys");
	listen();

	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(pki::Spec{}), _me));
}


//----------------------------------------------------------------------------------------------------------------------
// Revocation
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestTls, revokedCertificateIsRefused) {
	auto const revoked = issueFor(_me);
	auto const good = issueFor(_me);
	pki::writeRevoked(file("revoked"), _authority, {revoked.certificate.get()});
	_tls.revocationListFile = file("revoked");
	listen();

	EXPECT_EQ(Outcome::NoSession, attachWith(revoked, _me));
	EXPECT_EQ(Outcome::Attached, attachWith(good, _me));
}

TEST_F(TestTls, expiredRevocationListRefusesEveryone) {
	pki::writeRevoked(file("revoked"), _authority, {}, -60);
	_tls.revocationListFile = file("revoked");
	listen();
	EXPECT_EQ(Outcome::NoSession, attachWith(issueFor(_me), _me));
}

TEST_F(TestTls, revocationListMustCoverTheAuthority) {
	pki::writeRevoked(file("revoked"), _serverAuthority, {});
	_tls.revocationListFile = file("revoked");
	listen();
	EXPECT_EQ(Outcome::NoSession, attachWith(issueFor(_me), _me));
}

TEST_F(TestTls, reloadEndsSessionsOfRevokedCertificates) {
	auto const revoked = issueFor(_me);
	auto const good = issueFor(_me);
	pki::writeRevoked(file("revoked"), _authority, {});
	_tls.revocationListFile = file("revoked");
	listen();

	auto first = connect(&revoked);
	auto second = connect(&good);
	ASSERT_EQ(Outcome::Attached, first.attach(_me));
	ASSERT_EQ(Outcome::Attached, second.attach(_me));
	ASSERT_TRUE(_apsio->reloadCredentials().isOk());
	EXPECT_TRUE(first.isAlive());

	std::remove(file("revoked").c_str());
	pki::writeRevoked(file("revoked"), _authority, {revoked.certificate.get()});
	EXPECT_TRUE(first.isAlive());  // Not before it is told
	ASSERT_TRUE(_apsio->reloadCredentials().isOk());
	EXPECT_FALSE(first.isAlive());
	EXPECT_TRUE(second.isAlive());
	EXPECT_EQ(Outcome::NoSession, attachWith(revoked, _me));
	EXPECT_EQ(Outcome::Attached, attachWith(good, _me));
}

TEST_F(TestTls, reloadEndsSessionsOfKeysNoLongerListed) {
	auto const first = pki::issue(pki::Spec{});
	auto const second = pki::issue(pki::Spec{});
	std::ofstream{file("keys")} << first.keyDigest() << ' ' << _me << '\n' << second.keyDigest() << ' ' << _me << '\n';
	_tls.pinnedKeysFile = file("keys");
	listen();

	auto removed = connect(&first);
	auto reassigned = connect(&second);
	ASSERT_EQ(Outcome::Attached, removed.attach(_me));
	ASSERT_EQ(Outcome::Attached, reassigned.attach(_me));

	std::ofstream{file("keys")} << second.keyDigest() << " root\n";
	ASSERT_TRUE(_apsio->reloadCredentials().isOk());
	EXPECT_FALSE(removed.isAlive());
	EXPECT_FALSE(reassigned.isAlive());  // It is someone else's key now
}

TEST_F(TestTls, sessionsEndWhenTheirCertificateExpires) {
	auto const issueShort = [&]() {
		auto spec = userSpec(_me);
		spec.validUntil = 2;
		return pki::issue(spec, &_authority);
	};
	auto const lasting = issueFor(_me);
	auto const expiring = issueShort();
	auto const listed = issueShort();
	auto const listedLater = issueShort();
	_tls.pinnedKeysFile = file("keys");
	std::ofstream{file("keys")} << listed.keyDigest() << ' ' << _me << '\n';
	listen();

	std::vector<TlsClient> clients;
	for (auto const* const identity : {&lasting, &expiring, &listed, &listedLater}) {
		clients.push_back(connect(identity));
		ASSERT_EQ(Outcome::Attached, clients.back().attach(_me));
	}
	std::ofstream{file("keys"), std::ios::app} << listedLater.keyDigest() << ' ' << _me << '\n';
	ASSERT_TRUE(_apsio->reloadCredentials().isOk());
	EXPECT_EQ(4U, _apsio.takeStats().sessions);

	// None of them says anything: the server has to find out by itself
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions < 4; }));
	EXPECT_TRUE(_log.has(LogLevel::Warning, "the certificate of '" + _me + "' has expired"));
	EXPECT_FALSE(clients[1].isAlive());
	EXPECT_EQ(Outcome::NoSession, attachWith(expiring, _me));
	_iocontext.run_for(std::chrono::milliseconds{1500});
	EXPECT_TRUE(clients[0].isAlive());
	EXPECT_TRUE(clients[2].isAlive());  // It does not matter for keys that are listed
	EXPECT_TRUE(clients[3].isAlive());
}

TEST_F(TestTls, clientCanNotSendLargeCertificates) {
	// A key that is listed is accepted with any certificate, so nothing but the size can matter
	_tls.pinnedKeysFile = file("keys");
	auto const issueWith = [&](size_t size) {
		auto spec = pki::Spec{};
		spec.emails = {std::string(size, 'a') + "@example.org"};
		auto identity = pki::issue(spec);
		std::ofstream{file("keys"), std::ios::app} << identity.keyDigest() << ' ' << _me << '\n';
		return identity;
	};
	auto const large = issueWith(24 * 1024);
	auto const tooLarge = issueWith(40 * 1024);
	listen();
	EXPECT_EQ(Outcome::Attached, attachWith(large, _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(tooLarge, _me));
	EXPECT_EQ(1, _metrics.count(ClientEvent::HandshakeFailed));
}

TEST_F(TestTls, failedReloadChangesNothing) {
	listen();
	auto const mine = issueFor(_me);
	auto session = connect(&mine);
	ASSERT_EQ(Outcome::Attached, session.attach(_me));

	std::ofstream{file("users.crt")} << "not a certificate";
	EXPECT_TRUE(_apsio->reloadCredentials().isError());
	EXPECT_TRUE(session.isAlive());
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
}


//----------------------------------------------------------------------------------------------------------------------
// Connections
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestTls, olderVersionsAreRefused) {
	listen();
	auto const mine = issueFor(_me);
	EXPECT_EQ(Outcome::NoSession, connect(&mine, nullptr, TLS1_2_VERSION).attach(_me));
}

TEST_F(TestTls, noMessageButDataFollowsTheHandshake) {
	listen();
	auto const mine = issueFor(_me);
	auto client = connect(&mine);

	int handshakeMessages = 0;
	SSL_set_msg_callback(client.ssl(), [](int isSent, int, int type, void const*, size_t, SSL*, void* count) {
		*static_cast<int*>(count) += (!isSent && type == SSL3_RT_HANDSHAKE);
	});
	SSL_set_msg_callback_arg(client.ssl(), &handshakeMessages);
	ASSERT_EQ(Outcome::Attached, client.attach(_me));
	EXPECT_TRUE(client.isAlive());
	EXPECT_EQ(0, handshakeMessages);  // The kernel's client would end the connection
}

TEST_F(TestTls, plainTextIsNotServed) {
	listen();
	auto client = asio::ip::tcp::socket{_iocontext};
	client.connect({asio::ip::address_v4::loopback(), _port});

	byte buffer[64];
	auto writer = ByteWriter{wrapMemory(buffer)};
	auto messageWriter = styxe::RequestWriter{writer, 1};
	messageWriter << styxe::Request::Version{8192, styxe::kProtocolVersion};
	asio::write(client, asio_buffer(writer.viewWritten()));

	// The answer is a TLS alert at most
	std::vector<char> received;
	EXPECT_TRUE(outcomeOf(_iocontext, [&](auto handler) {
		asio::async_read(client, asio::dynamic_buffer(received), handler);
	}));
	EXPECT_LE(received.size(), 7U);

	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));
}

TEST_F(TestTls, stalledHandshakeIsEnded) {
	_config.requestTimeout = std::chrono::milliseconds{300};
	_config.maxConnections = 1;
	listen();
	auto client = asio::ip::tcp::socket{_iocontext};
	client.connect({asio::ip::address_v4::loopback(), _port});

	char buffer;
	auto const end = outcomeOf(_iocontext, [&](auto handler) {
		client.async_read_some(asio::buffer(&buffer, 1), handler);
	});
	ASSERT_TRUE(end);
	EXPECT_TRUE(*end);

	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));  // Its place is free again
}

TEST_F(TestTls, clientsWithoutCertificateTakeNoPlace) {
	_config.maxConnections = 2;
	listen();
	auto const mine		 = issueFor(_me);
	auto	   strangers = std::vector<asio::ip::tcp::socket>{};
	for (int i = 0; i < 8; ++i) {
		strangers.emplace_back(_iocontext).connect({asio::ip::address_v4::loopback(), _port});
	}
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions == strangers.size(); }));

	auto first = connect(&mine);
	EXPECT_EQ(Outcome::Attached, first.attach(_me));
	{
		auto second = connect(&mine);
		EXPECT_EQ(Outcome::Attached, second.attach(_me));
		EXPECT_EQ(Outcome::NoSession, attachWith(mine, _me));  // At once, as there is no place
		EXPECT_EQ(1, _metrics.count(ClientEvent::RefusedFull));
	}
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions == strangers.size() + 1; }));
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
}

TEST_F(TestTls, placeCanBeGoneWhenTheHandshakeIsDone) {
	_config.maxConnections = 1;
	listen();
	auto const mine = issueFor(_me);

	auto context = asio::ssl::context{asio::ssl::context::tls_client};
	SSL_CTX_use_certificate(context.native_handle(), mine.certificate.get());
	SSL_CTX_use_PrivateKey(context.native_handle(), mine.key.get());
	auto slow = asio::ssl::stream<asio::ip::tcp::socket>{_iocontext, context};
	slow.next_layer().connect({asio::ip::address_v4::loopback(), _port});
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions == 1; }));

	auto fast = connect(&mine);
	EXPECT_EQ(Outcome::Attached, fast.attach(_me));
	ASSERT_TRUE(
		succeeds(_iocontext, [&](auto handler) { slow.async_handshake(asio::ssl::stream_base::client, handler); }));
	char	   buffer;
	auto const end =
		outcomeOf(_iocontext, [&](auto handler) { slow.async_read_some(asio::buffer(&buffer, 1), handler); });
	ASSERT_TRUE(end);
	EXPECT_TRUE(*end);
	EXPECT_EQ(1, _metrics.count(ClientEvent::RefusedFull));
	EXPECT_TRUE(fast.isAlive());
}

TEST_F(TestTls, placesOfOneUserAreLimited) {
	_config.maxConnectionsPerUser = 2;
	listen();
	auto const mine	 = issueFor(_me);
	auto	   first = connect(&mine);
	EXPECT_EQ(Outcome::Attached, first.attach(_me));
	{
		auto second = connect(&mine);
		EXPECT_EQ(Outcome::Attached, second.attach(_me));
		EXPECT_EQ(Outcome::NoSession, attachWith(issueFor(_me), _me));  // Another certificate, but the same user
		EXPECT_TRUE(_log.has(LogLevel::Warning, "user '" + _me + "' has too many"));
	}
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions == 1; }));
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
}

namespace {

struct LittleMemory {
	MemoryManager	_memory{4 * 1024 * 1024};
};

/// There is memory for three handshakes at the same time.
struct TestTlsWithLittleMemory : public LittleMemory, public TestTls {
	TestTlsWithLittleMemory() : TestTls{false, _memory} {}

	/// Clients that begin a handshake and do not go on.
	std::vector<asio::ip::tcp::socket> stall(size_t count) {
		auto context = asio::ssl::context{asio::ssl::context::tls_client};
		auto const ssl = std::unique_ptr<SSL, decltype(&SSL_free)>{SSL_new(context.native_handle()), &SSL_free};
		SSL_set_bio(ssl.get(), BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
		SSL_connect(ssl.get());
		char hello[4096];
		auto const size = BIO_read(SSL_get_wbio(ssl.get()), hello, sizeof(hello));
		EXPECT_LT(0, size);

		auto clients = std::vector<asio::ip::tcp::socket>{};
		for (size_t i = 0; i < count; ++i) {
			auto& client = clients.emplace_back(_iocontext);
			client.connect({asio::ip::address_v4::loopback(), _port});
			client.send(asio::buffer(hello, static_cast<size_t>(size)));
		}
		return clients;
	}
};

}  // anonymous namespace


TEST_F(TestTlsWithLittleMemory, silentClientsDoNotLockOthersOut) {
	listen();
	auto const& handshakes = _apsio.shard().handshakes();
	ASSERT_EQ(3U, handshakes.maxPlaces());

	auto silent = stall(24);
	ASSERT_TRUE(runUntil(_iocontext, [&] { return handshakes.waitingCount() == 21; }));
	EXPECT_EQ(3U, handshakes.takenCount());
	EXPECT_LE(3 * impl::HandshakeGate::MemoryOfOne, _apsio.buffers().reservedSize());
	for (size_t i = 0; i < 10; ++i) {  // Nobody works for those who leave
		silent.pop_back();
	}

	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));
	EXPECT_EQ(0U, handshakes.waitingCount());
	EXPECT_LE(10, _metrics.count(ClientEvent::HandshakeFailed));
	EXPECT_TRUE(_apsio->reloadCredentials().isOk());	 // Ends those that still have a place
	EXPECT_EQ(0U, handshakes.takenCount());
}

TEST_F(TestTlsWithLittleMemory, silentClientsDoNotLockOthersOutOfAGateway) {
	_forwardTo = file("");
	listen();
	auto const silent = stall(20);
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.shard().handshakes().waitingCount() == 17; }));

	auto const mine = issueFor(_me);
	auto const client = connect(&mine);	 // Its user has no server, but the gateway knows who it is
	EXPECT_TRUE(runUntil(_iocontext, [&] { return _metrics.handshakes.size() == 1; }));
}

TEST_F(TestTlsWithLittleMemory, serverCanEndWhileClientsWait) {
	listen();
	auto const silent = stall(20);
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.shard().handshakes().waitingCount() == 17; }));
	_apsio.terminate();
}

TEST_F(TestTls, serverCanEndDuringHandshake) {
	listen();
	auto client = asio::ip::tcp::socket{_iocontext};
	client.connect({asio::ip::address_v4::loopback(), _port});
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{30});

	EXPECT_TRUE(_apsio->reloadCredentials().isOk());  // Ends it, as it has no certificate yet
	client = asio::ip::tcp::socket{_iocontext};
	client.connect({asio::ip::address_v4::loopback(), _port});
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{30});
	_apsio.terminate();
}

TEST_F(TestTls, memoryForLargeMessagesIsOnlyBorrowed) {
	listen();
	auto const mine = issueFor(_me);
	auto const& memory = getSystemHeapMemoryManager();
	auto const before = memory.size();

	auto client = connect(&mine);
	runUntil(_iocontext, [&] { return memory.size() > before; });
	EXPECT_LE(memory.size() - before, 2 * Server::BaseConfig::InitialMessageSize);

	ASSERT_EQ(Outcome::Attached, client.attach(_me, LargeMessage));
	EXPECT_LE(memory.size() - before, 2 * Server::BaseConfig::InitialMessageSize);

	expectLargeMessagesAreServed();
	EXPECT_EQ(0U, _apsio.buffers().lentCount());
	EXPECT_LE(LargeMessage, _apsio.buffers().idleSize());  // It was used, and is kept for anybody
}

TEST_F(TestTls, newestClientsAreShedFirst) {
	listen();
	auto const mine = issueFor(_me);
	std::vector<std::unique_ptr<TlsClient>> clients;
	for (int i = 0; i < 3; ++i) {
		clients.push_back(std::make_unique<TlsClient>(_iocontext, _port, file("ca.crt"), &mine));
		ASSERT_EQ(Outcome::Attached, clients.back()->attach(_me));
	}

	EXPECT_EQ(0U, _apsio->shedClients(0));
	EXPECT_EQ(2U, _apsio->shedClients(2));
	EXPECT_EQ(2, _metrics.count(ClientEvent::Shed));
	EXPECT_EQ(0, clients[2]->call(styxe::Request::Clunk{77}));
	EXPECT_EQ(0, clients[1]->call(styxe::Request::Clunk{77}));
	EXPECT_NE(0, clients[0]->call(styxe::Request::Clunk{77}));

	EXPECT_EQ(1U, _apsio->shedClients(100));
	EXPECT_EQ(0U, _apsio->shedClients(100));
	EXPECT_EQ(0U, _apsio.takeStats().sessions);
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));  // The server goes on
}

TEST_F(TestTls, clientsCanBeRefusedForAWhile) {
	listen();
	auto const mine = issueFor(_me);
	auto client = connect(&mine);
	ASSERT_EQ(Outcome::Attached, client.attach(_me));

	_apsio->refuseClients(true);
	EXPECT_EQ(Outcome::NoSession, attachWith(mine, _me));
	EXPECT_EQ(1, _metrics.count(ClientEvent::RefusedBusy));
	EXPECT_NE(0, client.call(styxe::Request::Clunk{77}));  // It is here already

	_apsio->refuseClients(false);
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
}

TEST_F(TestTls, manyLargeResponsesTakeTurns) {
	constexpr auto FileSize = size_t{40000};
	constexpr auto ClientCount = impl::SendGate::MaxTurns + 20;
	auto const maybeRamFs = _vfs.registerFilesystem<kasofs::RamFS>(FileSize);
	ASSERT_TRUE(maybeRamFs.isOk());
	ASSERT_TRUE(_vfs.mknode(_vfs.rootId(), "file", *maybeRamFs, kasofs::RamFS::kNodeType, kasofs::User{0, 0},
							kasofs::FilePermissions{0666}).isOk());
	_config.maxConnections = 200;
	listen();

	auto const mine = issueFor(_me);
	std::string content(FileSize, '\0');
	for (size_t i = 0; i < content.size(); ++i) {
		content[i] = static_cast<char>(i * 7 + i / 251);
	}
	std::vector<std::unique_ptr<TlsClient>> clients;
	for (size_t i = 0; i < ClientCount; ++i) {
		clients.push_back(std::make_unique<TlsClient>(_iocontext, _port, file("ca.crt"), &mine));
		ASSERT_EQ(Outcome::Attached, clients.back()->attach(_me, LargeMessage));
		ASSERT_TRUE(clients.back()->open("file", styxe::OpenMode::RDWR));
	}
	ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Write>(),
			  clients[0]->call(styxe::Request::Write{{2, 0}, wrapMemory(content.data(), content.size())}));

	byte buffer[64];
	auto writer = ByteWriter{wrapMemory(buffer)};
	auto messageWriter = styxe::RequestWriter{writer, 1};
	messageWriter << styxe::Request::Read{2, 0, FileSize};
	auto mostTurns = size_t{0};
	// On a busy computer, each turn can be over before the next client has asked
	for (int round = 0; round < 3 || (round < 30 && mostTurns < 2); ++round) {
		for (auto const& client : clients) {
			ASSERT_TRUE(client->send(writer.viewWritten()));
			mostTurns = std::max(mostTurns, _apsio.shard().gate().turnCount());
		}
		for (auto const& client : clients) {
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Read>(), client->receiveResponse());
			ASSERT_EQ(FileSize + sizeof(uint32), client->payloadSize);
			ASSERT_EQ(0, memcmp(content.data(), client->payload() + sizeof(uint32), content.size()));
		}
	}
#if defined(__linux__)  // Others do not tell what has yet to arrive, so that a turn is over at once
	EXPECT_LT(1U, mostTurns);
#endif
}

void
TestTls::expectLargeMessagesAreServed() {
	auto const maybeRamFs = _vfs.registerFilesystem<kasofs::RamFS>(4 * LargeMessage);
	ASSERT_TRUE(maybeRamFs.isOk());
	auto const root = kasofs::User{0, 0};
	auto const maybeFile = _vfs.mknode(_vfs.rootId(), "large", *maybeRamFs, kasofs::RamFS::kNodeType, root,
									   kasofs::FilePermissions{0666});
	ASSERT_TRUE(maybeFile.isOk());

	auto const mine = issueFor(_me);
	auto client = connect(&mine);
	ASSERT_EQ(Outcome::Attached, client.attach(_me, LargeMessage));

	byte pathBuffer[16];
	auto pathWriter = ByteWriter{wrapMemory(pathBuffer)};
	auto encoder = styxe::Encoder{pathWriter};
	encoder << StringView{"large"};
	auto const path = styxe::WalkPath{1, pathWriter.viewWritten()};
	ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Walk>(), client.call(styxe::Request::Walk{{RootFid, 2}, path}));
	ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Open>(), client.call(styxe::Request::Open{2, styxe::OpenMode::RDWR}));

	std::string content(LargeMessage - 100, '\0');
	for (size_t i = 0; i < content.size(); ++i) {
		content[i] = static_cast<char>(i * 7 + i / 251);
	}
	ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Write>(),
			  client.call(styxe::Request::Write{{2, 0}, wrapMemory(content.data(), content.size())}));
	ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Read>(), client.call(styxe::Request::Read{2, 0, LargeMessage}));
	ASSERT_EQ(content.size() + sizeof(uint32), client.payloadSize);
	EXPECT_EQ(0, memcmp(content.data(), client.payload() + sizeof(uint32), content.size()));
}

/**
 * Request more than fits into the buffers of a connection, read what has arrived, and leave. The server then closes its end
 * while the kernel still has encrypted data, which it tries to send. If that raised a signal, this process would end.
 */
void
TestTls::leaveWhileServed(TlsClient& client) {
	byte buffer[256];
	auto writer = ByteWriter{wrapMemory(buffer)};
	for (styxe::Tag tag = 1; tag <= 8; ++tag) {
		auto request = styxe::RequestWriter{writer, tag};
		request << styxe::Request::Read{2, 0, LargeMessage};
		ASSERT_TRUE(request.finish().isOk());
	}
	ASSERT_TRUE(client.send(writer.viewWritten()));
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{50});
	client.discardReceived();
	client.disconnect();
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{50});
}

TEST_F(TestTls, largeMessagesAreServed) {
	listen();
	expectLargeMessagesAreServed();
}


#if defined(__linux__)

//----------------------------------------------------------------------------------------------------------------------
// Encryption by the kernel, or by the library
//----------------------------------------------------------------------------------------------------------------------

namespace {

/// Whether the kernel can encrypt: a process without privileges can not load the module for it.
bool
hasKernelTls() {
	auto iocontext = asio::io_context{};
	auto acceptor = asio::ip::tcp::acceptor{iocontext, {asio::ip::address_v4::loopback(), 0}};
	auto client = asio::ip::tcp::socket{iocontext};
	client.connect(acceptor.local_endpoint());
	return setsockopt(client.native_handle(), IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) == 0;
}


/// Who encrypts, and who sends.
struct Sender {
	bool	isKernel;
	bool	isThread;
};

/// Serves files of a disk.
struct TestTlsFiles : public TestTls, public ::testing::WithParamInterface<Sender> {
	TestTlsFiles() : TestTls{GetParam().isThread} {}

	void SetUp() override {
		if (GetParam().isKernel && !hasKernelTls()) {
			GTEST_SKIP() << "The kernel has no TLS: sudo modprobe tls";
		}

		TestTls::SetUp();
		_tls.usesKernel = GetParam().isKernel;
		_strategy = std::make_unique<AnyoneIsMe>();
		std::filesystem::create_directory(file("disk"));
		auto maybeDriver = kasofs::HostFS::make(asView(file("disk")));
		ASSERT_TRUE(maybeDriver.isOk());
		auto const maybeId = _vfs.registerFilesystem(maybeDriver.moveResult());
		ASSERT_TRUE(maybeId.isOk());
		ASSERT_TRUE(_vfs.mount(_vfs.rootId(), "disk", *maybeId).isOk());

		for (size_t i = 0; i < _content.size(); ++i) {
			_content[i] = static_cast<char>(i * 7 + i / 251);
		}
		std::ofstream{file("disk/large")} << _content;
		listen();
	}

	/// HostFS serves only the user who runs the tests. The certificate has been verified before this.
	struct AnyoneIsMe final : public Auth::Strategy {
		apsio::Result<kasofs::User>
		authenticate(Auth::Claim const&) override { return Ok(kasofs::User{getuid(), getgid()}); }
	};

	/// A client that has opened the file.
	std::unique_ptr<TlsClient> openFile(styxe::OpenMode mode = styxe::OpenMode::READ, size_t padding = 0,
										Optional<int> segmentSize = none) {
		auto const mine = issueFor(_me);
		auto client = std::make_unique<TlsClient>(_iocontext, _port, file("ca.crt"), &mine, nullptr,
												  TLS1_3_VERSION, padding, segmentSize);
		auto const version = client->call(styxe::Request::Version{LargeMessage, styxe::kProtocolVersion});
		EXPECT_EQ(styxe::messageCodeOf<styxe::Response::Version>(), version);
		EXPECT_EQ(styxe::messageCodeOf<styxe::Response::Attach>(),
				  client->call(styxe::Request::Attach{RootFid, styxe::kNoFID, asView(_me), "/disk"}));
		EXPECT_TRUE(client->open("large", mode));
		return client;
	}

	void expectRead(TlsClient& client, size_t offset, uint32 count) {
		auto const expected = _content.substr(offset, std::min<size_t>(count, LargeMessage - 11));
		ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Read>(), client.call(styxe::Request::Read{2, offset, count}));
		ASSERT_EQ(expected.size() + sizeof(uint32), client.payloadSize) << offset;
		ASSERT_EQ(0, memcmp(expected.data(), client.payload() + sizeof(uint32), expected.size())) << offset;
	}

	std::string	_content = std::string(3 * LargeMessage + 77, '\0');
};

}  // namespace


TEST_P(TestTlsFiles, dataArrivesAsItIs) {
	auto client = openFile();
	for (auto const count : {uint32{10}, uint32{40000}, uint32{LargeMessage}}) {
		for (auto const offset : {size_t{0}, size_t{4095}, size_t{1234567}, _content.size() - 50000, _content.size()}) {
			expectRead(*client, offset, count);
		}
	}
	// What is not encrypted by the kernel must not be spliced
	EXPECT_EQ(GetParam().isKernel, _apsio.pipes().idleCount() > 0);
}

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define APSIO_HAS_OTHER_HEAP
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define APSIO_HAS_OTHER_HEAP
#endif
#endif

#if defined(__GLIBC__) && __GLIBC_PREREQ(2, 33) && !defined(APSIO_HAS_OTHER_HEAP)
/// The limit of memory means little if sessions take more than is counted
TEST_P(TestTlsFiles, memoryOfSessionsIsCounted) {
	constexpr auto ClientCount = size_t{30};
	constexpr auto HeapOverhead = 128.0;  // The heap rounds up what it gives: 36 to 58 bytes per client were measured
	auto const inUse = [] { return mallinfo2().uordblks + mallinfo2().hblkhd; };
	auto const counted = [&] { return getSystemHeapMemoryManager().size() + _apsio.buffers().reservedSize(); };
	auto clients = std::vector<std::unique_ptr<TlsClient>>{};
	auto const data = wrapMemory(_content.data(), 4096);
	for (size_t i = 0; i < ClientCount; ++i) {
		clients.emplace_back(openFile(styxe::OpenMode::RDWR));
		for (int count = 0; count < 3; ++count) {
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Write>(),
					  clients.back()->call(styxe::Request::Write{2, 0, data}));
		}
	}

	// Clients are in this process too, so see what is freed when the server is done with them
	auto const inUseBefore = inUse();
	auto const countedBefore = counted();
	EXPECT_EQ(ClientCount, _apsio->shedClients(ClientCount));
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.buffers().reservedSize() == 0; }));
	auto const used = static_cast<double>(inUseBefore - inUse()) / ClientCount;
	auto const known = static_cast<double>(countedBefore - counted()) / ClientCount;
	EXPECT_LE(used, known + HeapOverhead);
	EXPECT_LE(known, used * 1.1);
	RecordProperty("used", std::to_string(used));
	RecordProperty("known", std::to_string(known));
}
#endif

TEST_P(TestTlsFiles, writesArriveAsTheyAre) {
	// The server may have the kernel expect no padding, which is only a guess
	for (size_t const padding : {0, 4096}) {
		auto client = openFile(styxe::OpenMode::WRITE, padding);
		client->recordSize = (padding > 0) ? 5000 : 16 * 1024;  // Full records have no room for padding
		for (auto const offset : {size_t{0}, size_t{1234567}}) {
			std::reverse(_content.begin(), _content.end());
			auto const data = wrapMemory(_content.data() + offset, LargeMessage - 23);
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Write>(),
					  client->call(styxe::Request::Write{2, offset, data}));
			auto stored = std::string(data.size(), '\0');
			auto disk = std::ifstream{file("disk/large"), std::ios::binary};
			disk.seekg(static_cast<std::streamoff>(offset));
			disk.read(stored.data(), static_cast<std::streamsize>(stored.size()));
			EXPECT_EQ(0, memcmp(stored.data(), data.dataAddress(), stored.size())) << padding << " at " << offset;
		}
	}
}

/**
 * With the packets of a network, a client can send less than one record of a large write at first. It waits for the
 * server to acknowledge that, which takes 40 ms if the kernel decrypts, unless the server asks for less.
 */
TEST_P(TestTlsFiles, firstLargeWriteIsNotDelayed) {
	constexpr int SegmentSize = 1448;
	auto const data = wrapMemory(_content.data(), 64 * 1024);
	auto fastest = std::chrono::steady_clock::duration::max();  // Others may use this computer too
	for (int i = 0; i < 5; ++i) {
		auto client = openFile(styxe::OpenMode::WRITE, 0, SegmentSize);
		auto const begin = std::chrono::steady_clock::now();
		ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Write>(), client->call(styxe::Request::Write{2, 0, data}));
		fastest = std::min(fastest, std::chrono::steady_clock::now() - begin);
	}

	EXPECT_LT(fastest, std::chrono::milliseconds{30});
}

/// The kernel acknowledges a few packets quickly after a pause. Small requests use that up
TEST_P(TestTlsFiles, largeWriteAfterSmallRequestsIsNotDelayed) {
	constexpr int SegmentSize = 1448;
	auto const data = wrapMemory(_content.data(), 256 * 1024);
	auto fastest = std::chrono::steady_clock::duration::max();
	for (int i = 0; i < 5; ++i) {
		auto client = openFile(styxe::OpenMode::WRITE, 0, SegmentSize);
		for (int count = 0; count < 40; ++count) {
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Stat>(), client->call(styxe::Request::Stat{2}));
		}
		auto const begin = std::chrono::steady_clock::now();
		ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Write>(), client->call(styxe::Request::Write{2, 0, data}));
		fastest = std::min(fastest, std::chrono::steady_clock::now() - begin);
	}

	EXPECT_LT(fastest, std::chrono::milliseconds{30});
}

TEST_P(TestTlsFiles, clientCanLeaveInTheMiddle) {
	for (int i = 0; i < 3; ++i) {
		auto client = openFile();
		byte buffer[256];
		auto writer = ByteWriter{wrapMemory(buffer)};
		for (styxe::Tag tag = 1; tag <= 4; ++tag) {
			auto request = styxe::RequestWriter{writer, tag};
			request << styxe::Request::Read{2, 0, LargeMessage};
			ASSERT_TRUE(request.finish().isOk());
		}
		ASSERT_TRUE(client->send(writer.viewWritten()));
		runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{20});
		client->disconnect();  // If the server got a signal for writing now, this process would end
		runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{50});
	}
	expectRead(*openFile(), 0, LargeMessage);
}

TEST_P(TestTlsFiles, clientCanLeaveWhenItHasReadAll) {
	for (int i = 0; i < 5; ++i) {
		leaveWhileServed(*openFile());
	}
	expectRead(*openFile(), 0, LargeMessage);
}

TEST_P(TestTlsFiles, kernelEncryptsIfItIsAskedTo) {
	auto const client = openFile();
	EXPECT_TRUE(_log.has(LogLevel::Info, "TLS: connection of '"));
	expectRead(*client, 0, impl::RequestContext::MinPipedSize - 100);  // Its answer is a bit larger
	EXPECT_FALSE(_log.has(LogLevel::Info, KernelBegins));  // It takes memory, and more time for small answers

	expectRead(*client, 0, impl::RequestContext::MinPipedSize);
	EXPECT_EQ(GetParam().isKernel, _log.has(LogLevel::Info, KernelBegins));
	expectRead(*client, 100, 10);
}

TEST_P(TestTlsFiles, threadsSendLargeAnswers) {
	auto const client = openFile();
	expectRead(*client, 0, 40000);
	EXPECT_EQ(0U, _apsio.takeStats().sendWork.peak);
	expectRead(*client, 100, LargeMessage);
	EXPECT_EQ(GetParam().isThread ? 1U : 0U, _apsio.takeStats().sendWork.peak);
	// The client can have the answer before the thread has told the server that it is done
	EXPECT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sendWork.now == 0; }));
}

/// The kernel can only begin when nothing waits that is encrypted already, or that would be encrypted once more.
TEST_P(TestTlsFiles, senderCanChangeWhileDataWaits) {
	constexpr uint32 Sizes[] = {100000, 100000, 100000, 100000, 100000, 100000, LargeMessage - 11, 10};
	constexpr size_t RequestCount = 160;
	auto client = openFile();
	auto buffer = std::vector<byte>(RequestCount * 32);
	auto writer = ByteWriter{wrapMemory(buffer.data(), buffer.size())};
	auto const sizeOf = [&](size_t i) { return i < RequestCount / 2 ? Sizes[0] : Sizes[i % std::size(Sizes)]; };
	for (size_t i = 0; i < RequestCount; ++i) {
		auto request = styxe::RequestWriter{writer, static_cast<styxe::Tag>(i + 1)};
		request << styxe::Request::Read{2, i * 1000, sizeOf(i)};
		ASSERT_TRUE(request.finish().isOk());
	}
	ASSERT_TRUE(client->send(writer.viewWritten()));
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{200});  // The socket is full by then

	for (size_t i = 0; i < RequestCount; ++i) {  // Some can overtake others
		ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Read>(), client->receiveResponse()) << i;
		auto const tag = client->tag();
		ASSERT_TRUE(tag >= 1 && tag <= RequestCount);
		ASSERT_EQ(sizeOf(tag - 1u) + sizeof(uint32), client->payloadSize);
		ASSERT_EQ(0, memcmp(_content.data() + (tag - 1u) * 1000, client->payload() + sizeof(uint32), sizeOf(tag - 1u)));
	}
	EXPECT_EQ(GetParam().isKernel, _log.has(LogLevel::Info, KernelBegins));
}

/// A client that decides which bytes of its records go together.
struct PiecewiseClient {
	PiecewiseClient(TestLoop& iocontext, uint16 port, std::string const& authorities,
					pki::Identity const& identity)
		: _iocontext{iocontext}
		, _socket{iocontext}
	{
		SSL_CTX_load_verify_file(_context.get(), authorities.c_str());
		SSL_CTX_use_certificate(_context.get(), identity.certificate.get());
		SSL_CTX_use_PrivateKey(_context.get(), identity.key.get());
		_ssl.reset(SSL_new(_context.get()));
		_arrived = BIO_new(BIO_s_mem());
		_sent = BIO_new(BIO_s_mem());
		SSL_set_bio(_ssl.get(), _arrived, _sent);
		_socket.connect({asio::ip::address_v4::loopback(), port});
		_socket.set_option(asio::ip::tcp::no_delay{true});
	}

	/// Do the handshake. What ends it is not sent, so that a request can go with it.
	bool shakeHands() {
		while (SSL_connect(_ssl.get()) != 1) {
			if (!sendInPieces(_socket.is_open() ? 100000 : 0) || !receive()) {
				return false;
			}
		}
		return true;
	}

	/// Add a request to what is not sent yet, in records of a size.
	template <typename Request>
	void add(Request const& request, size_t recordSize = 16384, styxe::Tag tag = 1) {
		auto buffer = std::vector<byte>(LargeMessage);
		auto writer = ByteWriter{wrapMemory(buffer.data(), buffer.size())};
		auto messageWriter = styxe::RequestWriter{writer, tag};
		messageWriter << request;
		auto const size = writer.viewWritten().size();
		for (size_t offset = 0; offset < size; offset += recordSize) {
			SSL_write(_ssl.get(), buffer.data() + offset, static_cast<int>(std::min(recordSize, size - offset)));
		}
	}

	std::string takeUnsent() {
		auto unsent = std::string(BIO_ctrl_pending(_sent), '\0');
		BIO_read(_sent, unsent.data(), static_cast<int>(unsent.size()));
		return unsent;
	}

	/// Send bytes a few at a time. The server has read each before the next one comes.
	bool sendInPieces(size_t pieceSize) { return sendInPieces(takeUnsent(), pieceSize); }

	bool sendInPieces(std::string const& bytes, size_t pieceSize) {
		asio::error_code ec;
		for (size_t offset = 0; offset < bytes.size() && !ec; offset += pieceSize) {
			asio::write(_socket, asio::buffer(bytes.data() + offset, std::min(pieceSize, bytes.size() - offset)), ec);
			_iocontext.restart();
			_iocontext.poll();
		}
		return !ec;
	}

	/// Type of the next response, or 0 if there is none.
	byte receiveResponse() {
		byte header[7];
		if (!receiveText(header, sizeof(header))) {
			return 0;
		}
		uint32 size = 0;
		memcpy(&size, header, sizeof(size));
		payload.resize(size - sizeof(header));
		return receiveText(payload.data(), payload.size()) ? header[4] : byte{0};
	}

	std::vector<byte> payload{};

private:
	bool receive() {
		char buffer[16384];
		size_t size = 0;
		auto const isOk = succeeds(_iocontext, [&](auto handler) {
			_socket.async_read_some(asio::buffer(buffer), [&size, handler](asio::error_code const& ec, size_t count) {
				size = count;
				handler(ec);
			});
		});
		return isOk && BIO_write(_arrived, buffer, static_cast<int>(size)) > 0;
	}

	bool receiveText(byte* dest, size_t size) {
		while (size > 0) {
			auto const count = SSL_read(_ssl.get(), dest, static_cast<int>(size));
			if (count > 0) {
				dest += count;
				size -= static_cast<size_t>(count);
			} else if (SSL_get_error(_ssl.get(), count) != SSL_ERROR_WANT_READ || !receive()) {
				return false;
			}
		}
		return true;
	}

	TestLoop&											_iocontext;
	asio::ip::tcp::socket										_socket;
	std::unique_ptr<SSL_CTX, pki::Deleter<SSL_CTX_free>>		_context{SSL_CTX_new(TLS_client_method())};
	std::unique_ptr<SSL, pki::Deleter<SSL_free>>				_ssl;
	BIO*														_arrived{nullptr};
	BIO*														_sent{nullptr};
};

/// Whatever arrives together or apart, the requests are the same
TEST_P(TestTlsFiles, recordsCanBeCutAnywhere) {
	auto const mine = issueFor(_me);
	for (size_t const recordSize : {1, 11, 5000, 16384}) {
		for (size_t const pieceSize : {1, 4, 23, 4096, 100000}) {
			auto const dataSize = std::min({recordSize * 300, pieceSize * 3000, size_t{100000}});
			SCOPED_TRACE(std::to_string(recordSize) + " in pieces of " + std::to_string(pieceSize));
			auto client = PiecewiseClient{_iocontext, _port, file("ca.crt"), mine};
			ASSERT_TRUE(client.shakeHands());
			client.add(styxe::Request::Version{LargeMessage, styxe::kProtocolVersion}, recordSize);
			ASSERT_TRUE(client.sendInPieces(pieceSize));  // Together with the end of the handshake
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Version>(), client.receiveResponse());

			client.add(styxe::Request::Attach{RootFid, styxe::kNoFID, asView(_me), "/disk"}, recordSize, 1);
			byte pathBuffer[64];
			auto pathWriter = ByteWriter{wrapMemory(pathBuffer)};
			auto encoder = styxe::Encoder{pathWriter};
			encoder << StringView{"large"};
			client.add(styxe::Request::Walk{{RootFid, 2}, styxe::WalkPath{1, pathWriter.viewWritten()}}, recordSize, 2);
			client.add(styxe::Request::Open{2, styxe::OpenMode::RDWR}, recordSize, 3);
			std::reverse(_content.begin(), _content.end());
			client.add(styxe::Request::Write{{2, 0}, wrapMemory(_content.data(), dataSize)}, recordSize, 4);
			ASSERT_TRUE(client.sendInPieces(pieceSize));
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Attach>(), client.receiveResponse());
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Walk>(), client.receiveResponse());
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Open>(), client.receiveResponse());
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Write>(), client.receiveResponse());
			client.add(styxe::Request::Read{2, 0, static_cast<uint32>(dataSize)}, recordSize, 5);
			ASSERT_TRUE(client.sendInPieces(pieceSize));
			ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Read>(), client.receiveResponse());
			ASSERT_EQ(dataSize + sizeof(uint32), client.payload.size());
			ASSERT_EQ(0, memcmp(_content.data(), client.payload.data() + sizeof(uint32), dataSize));
		}
	}
}

TEST_P(TestTlsFiles, damagedRecordEndsTheConnection) {
	auto const mine = issueFor(_me);
	auto client = PiecewiseClient{_iocontext, _port, file("ca.crt"), mine};
	ASSERT_TRUE(client.shakeHands());
	client.add(styxe::Request::Version{LargeMessage, styxe::kProtocolVersion});
	ASSERT_TRUE(client.sendInPieces(100000));
	ASSERT_EQ(styxe::messageCodeOf<styxe::Response::Version>(), client.receiveResponse());

	client.add(styxe::Request::Attach{RootFid, styxe::kNoFID, asView(_me), "/disk"});
	auto record = client.takeUnsent();
	record[10] = static_cast<char>(record[10] ^ 1);
	ASSERT_TRUE(client.sendInPieces(record, record.size()));
	EXPECT_EQ(0, client.receiveResponse());
	EXPECT_TRUE(_log.has(LogLevel::Warning, "TLS: connection refused"));
	expectRead(*openFile(), 0, 100);
}

TEST_P(TestTlsFiles, keysCanBeChanged) {
	auto client = openFile();
	expectRead(*client, 0, LargeMessage);
	ASSERT_EQ(1, SSL_key_update(client->ssl(), SSL_KEY_UPDATE_REQUESTED));
	auto const start = std::chrono::steady_clock::now();
	auto const isAlive = client->isAlive();
	if (!GetParam().isKernel) {
		EXPECT_TRUE(isAlive);
	}
	// The connection may end, but the request that came with the new keys may not get lost
	EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds{3});
	if (isAlive) {  // Not every kernel and OpenSSL can do it. Then the connection ends, but nothing else happens
		expectRead(*client, 100, LargeMessage);
		expectRead(*client, 200, 10);
	}
	expectRead(*openFile(), 0, LargeMessage);
}

TEST_P(TestTlsFiles, keysCanBeChangedWhileDataIsSent) {
	for (int i = 0; i < 10; ++i) {
		auto client = openFile();
		byte buffer[256];
		auto writer = ByteWriter{wrapMemory(buffer)};
		for (styxe::Tag tag = 1; tag <= 5; ++tag) {
			auto request = styxe::RequestWriter{writer, tag};
			request << styxe::Request::Read{2, 0, LargeMessage};
			ASSERT_TRUE(request.finish().isOk());
		}
		auto const requests = writer.viewWritten();
		auto const last = requests.size() / 5 * 4;
		ASSERT_TRUE(client->send(requests.slice(0, last)));
		runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{i % 4});
		ASSERT_EQ(1, SSL_key_update(client->ssl(), SSL_KEY_UPDATE_REQUESTED));
		if (!client->send(requests.slice(last, requests.size()))) {  // The new keys go with this
			continue;
		}

		// As with keysCanBeChanged, the connection may end. But what arrives is good
		int count = 0;
		while (count < 5 && client->receiveResponse() == styxe::messageCodeOf<styxe::Response::Read>()) {
			ASSERT_EQ(LargeMessage - 11 + sizeof(uint32), client->payloadSize);
			ASSERT_EQ(0, memcmp(_content.data(), client->payload() + sizeof(uint32), LargeMessage - 11));
			++count;
		}
		if (!GetParam().isKernel) {
			EXPECT_EQ(5, count);
		}
	}
}

INSTANTIATE_TEST_SUITE_P(Kernel, TestTlsFiles, ::testing::Values(Sender{true, false}));
INSTANTIATE_TEST_SUITE_P(KernelOnThreads, TestTlsFiles, ::testing::Values(Sender{true, true}));
INSTANTIATE_TEST_SUITE_P(Library, TestTlsFiles, ::testing::Values(Sender{false, false}));
INSTANTIATE_TEST_SUITE_P(LibraryOnThreads, TestTlsFiles, ::testing::Values(Sender{false, true}));

#endif  // __linux__


//----------------------------------------------------------------------------------------------------------------------
// Forwarding
//----------------------------------------------------------------------------------------------------------------------

namespace {

/// A TLS endpoint that passes connections on, and the server of one user.
struct TestForwarding : public TestTls {
	using TestTls::TestTls;

	void SetUp() override {
		TestTls::SetUp();
		_forwardTo = file("sockets");
		std::filesystem::create_directory(_forwardTo);
		_strategy = std::make_unique<Auth::DenyAll>();  // It has no say
	}

	/// Listen as the server of a user.
	void serve(std::string const& user) {
		auto maybeRules = makeArrayOf<Auth::Policy::ACL>(
			Auth::Policy::ACL{{"*", "*"}, std::make_unique<SocketUsers>()});
		auto config = Server::Config{};
		config.authPolicy = Auth::Policy{maybeRules.moveResult()};
#if defined(__linux__)
		if (_takesConnections) {
			config.gatewayUid = uint32{getuid()};
		}
#endif
		auto const path = _forwardTo + '/' + user;
		ASSERT_TRUE(_apsio.listen(DialString{kProtocolUnix, asView(path), {}}, mv(config)).isOk());
	}

	bool	_takesConnections{false};
};

/// The server of a user, and whether it uses other threads to send.
struct Backend {
	bool	takesConnections{false};
	bool	sendsOnThreads{false};
	bool	usesKernel{true};  //!< If it can
};

struct TestForwardingTo : public TestForwarding, public ::testing::WithParamInterface<Backend> {
	TestForwardingTo() : TestForwarding{GetParam().sendsOnThreads} {}

	void SetUp() override {
		TestForwarding::SetUp();
		_takesConnections = GetParam().takesConnections;
		_tls.usesKernel = GetParam().usesKernel;
	}
};

}  // namespace


TEST_P(TestForwardingTo, userReachesTheirServerOnly) {
	serve(_me);
	listen();
	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));
	EXPECT_EQ(Outcome::Refused, attachWith(issueFor(_me), "root"));  // By the server of the user
	EXPECT_EQ(2U, _metrics.handshakes.size());
	EXPECT_EQ(0, _metrics.count(ClientEvent::HandshakeFailed));
#if defined(__linux__)
	EXPECT_EQ(GetParam().takesConnections, _log.has(LogLevel::Info, "was handed over"));
#endif
	// The server of the user only knows where a client is if it has the connection itself
	EXPECT_EQ(_log.has(LogLevel::Info, "was handed over"), std::ranges::any_of(_log.lines, [](auto const& line) {
		return line.second.starts_with("127.0.0.1:") && line.second.contains(": Attach allowed: ");
	}));

	EXPECT_EQ(Outcome::NoSession, attachWith(issueFor("other"), _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(issueFor("../sockets/" + _me), _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(issueFor("./" + _me), _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(issueFor(std::string(150, 'x')), _me));
	EXPECT_EQ(Outcome::NoSession, attachWith(pki::issue(userSpec(_me)), _me));  // Signed by itself
	EXPECT_EQ(1, _metrics.count(ClientEvent::HandshakeFailed));  // Only this one: the others have a valid certificate
	EXPECT_EQ(Outcome::NoSession, connect(nullptr).attach(_me));
	EXPECT_EQ(Outcome::Attached, attachWith(issueFor(_me), _me));
}

TEST_F(TestForwarding, nameOfSocketIsOneFile) {
	for (auto const* const name : {"alice", "a.b", "a-b_c", "ALICE", "\xc3\xa9"}) {
		EXPECT_TRUE(impl::isSocketName(name)) << name;
	}
	for (auto const* const name : {"", ".", "..", ".hidden", "a/b", "/a", "a/", "a\nb", "\x1b[2J", "a\x7f"}) {
		EXPECT_FALSE(impl::isSocketName(name)) << name;
	}

	// Characters that only mean something to Windows
#ifdef _WIN32
	constexpr bool IsAllowed = false;
#else
	constexpr bool IsAllowed = true;
#endif
	for (auto const* const name : {"a\\b", "a\\..\\b", "C:a", "alice:stream", "alice.", "alice "}) {
		EXPECT_EQ(IsAllowed, impl::isSocketName(name)) << name;
	}
}

TEST_P(TestForwardingTo, largeMessagesAreForwarded) {
	serve(_me);
	listen();
	expectLargeMessagesAreServed();
#if defined(__linux__)
	// The gateway decides who encrypts, as the other server does not have its settings. When it copies, it never pays off
	auto const isKernel = GetParam().takesConnections && GetParam().usesKernel && hasKernelTls();
	EXPECT_EQ(isKernel, _log.has(LogLevel::Info, KernelBegins));
#endif
}

TEST_P(TestForwardingTo, eachSideNoticesTheEndOfTheOther) {
	_config.maxConnections = 1;
	serve(_me);
	listen();
	auto const mine = issueFor(_me);
	auto const areAllEnded = [&] { return _apsio.takeStats().sessions == 0; };
	{
		auto client = connect(&mine);
		ASSERT_EQ(Outcome::Attached, client.attach(_me));
		EXPECT_FALSE(areAllEnded());
	}
	EXPECT_TRUE(runUntil(_iocontext, areAllEnded));

	auto client = connect(&mine);  // The only place is free again
	ASSERT_EQ(Outcome::Attached, client.attach(_me));
	EXPECT_EQ(0, client.call(styxe::Request::Version{16, styxe::kProtocolVersion}));  // Ends the session of the user
	EXPECT_TRUE(runUntil(_iocontext, areAllEnded));
}

TEST_P(TestForwardingTo, oneUserCanNotTakeAllPlaces) {
	_config.maxConnections		  = 3;
	_config.maxConnectionsPerUser = 1;
	serve(_me);
	serve("other");
	listen();
	auto const mine = issueFor(_me);
	{
		auto client = connect(&mine);
		ASSERT_EQ(Outcome::Attached, client.attach(_me));
		EXPECT_EQ(Outcome::NoSession, attachWith(mine, _me));
		EXPECT_EQ(1, _metrics.count(ClientEvent::RefusedFull));
		EXPECT_EQ(Outcome::Attached, attachWith(issueFor("other"), _me));  // The server there lets me in
		EXPECT_TRUE(client.isAlive());
	}
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions == 0; }));
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
}

TEST_P(TestForwardingTo, reloadEndsSessionsOfRevokedCertificates) {
	auto const revoked = issueFor(_me);
	auto const good = issueFor(_me);
	pki::writeRevoked(file("revoked"), _authority, {});
	_tls.revocationListFile = file("revoked");
	serve(_me);
	listen();

	auto first = connect(&revoked);
	auto second = connect(&good);
	ASSERT_EQ(Outcome::Attached, first.attach(_me));
	ASSERT_EQ(Outcome::Attached, second.attach(_me));

	std::remove(file("revoked").c_str());
	pki::writeRevoked(file("revoked"), _authority, {revoked.certificate.get()});
	ASSERT_TRUE(_apsio->reloadCredentials().isOk());
	EXPECT_FALSE(first.isAlive());
	EXPECT_TRUE(second.isAlive());
}

TEST_P(TestForwardingTo, sessionsEndWhenTheirCertificateExpires) {
	auto spec = userSpec(_me);
	spec.validUntil = 2;
	auto const expiring = pki::issue(spec, &_authority);
	auto const lasting = issueFor(_me);
	serve(_me);
	listen();

	auto first = connect(&expiring);
	auto second = connect(&lasting);
	ASSERT_EQ(Outcome::Attached, first.attach(_me));
	ASSERT_EQ(Outcome::Attached, second.attach(_me));
	auto const before = _apsio.takeStats().sessions;  // Those of the gateway, and those of the user's server
	ASSERT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions <= before - 2; }));
	EXPECT_TRUE(_log.has(LogLevel::Warning, "the certificate of '" + _me + "' has expired"));
	EXPECT_FALSE(first.isAlive());
	EXPECT_TRUE(second.isAlive());
}

TEST_P(TestForwardingTo, stalledHandshakeIsEnded) {
	_config.requestTimeout = std::chrono::milliseconds{300};
	_config.maxConnections = 1;
	serve(_me);
	listen();
	auto client = asio::ip::tcp::socket{_iocontext};
	client.connect({asio::ip::address_v4::loopback(), _port});

	char buffer;
	auto const end = outcomeOf(_iocontext, [&](auto handler) {
		client.async_read_some(asio::buffer(&buffer, 1), handler);
	});
	ASSERT_TRUE(end);
	EXPECT_TRUE(*end);

	auto const mine = issueFor(_me);
	auto idle = connect(&mine);
	ASSERT_EQ(Outcome::Attached, idle.attach(_me));
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{500});
	EXPECT_TRUE(idle.isAlive());  // Only the server of the user limits how long it can be idle
}

INSTANTIATE_TEST_SUITE_P(Copies, TestForwardingTo, ::testing::Values(Backend{false, false}));
INSTANTIATE_TEST_SUITE_P(HandsOver, TestForwardingTo, ::testing::Values(Backend{true, false}));
INSTANTIATE_TEST_SUITE_P(HandsOverWithoutKernel, TestForwardingTo, ::testing::Values(Backend{true, false, false}));
INSTANTIATE_TEST_SUITE_P(HandsOverToThreads, TestForwardingTo, ::testing::Values(Backend{true, true}));

TEST_F(TestForwarding, clientThatReceivesNothingIsEnded) {
	_config.requestTimeout = std::chrono::milliseconds{300};
	// Windows does not bind a Unix socket that has the option to reuse its address, which is the default here
	auto backend = asio::local::stream_protocol::acceptor{_iocontext, {_forwardTo + '/' + _me}, false};
	listen();
	auto const mine = issueFor(_me);
	auto client = connect(&mine);
#if defined(__linux__)
	{  // It is offered the connection first, and does not take it
		auto offer = asio::local::stream_protocol::socket{_iocontext};
		ASSERT_TRUE(succeeds(_iocontext, [&](auto handler) { backend.async_accept(offer, handler); }));
	}
#endif
	auto connection = asio::local::stream_protocol::socket{_iocontext};
	ASSERT_TRUE(succeeds(_iocontext, [&](auto handler) { backend.async_accept(connection, handler); }));

	// Send for as long as somebody takes it
	auto const content = std::vector<char>(64 * 1024 * 1024);
	auto const end = outcomeOf(_iocontext, [&](auto handler) {
		asio::async_write(connection, asio::buffer(content), handler);
	});
	ASSERT_TRUE(end);
	EXPECT_TRUE(*end);
}

TEST_F(TestForwarding, neitherSideHasToReceiveAtOnce) {
	auto backend = asio::local::stream_protocol::acceptor{_iocontext, {_forwardTo + '/' + _me}, false};
	listen();
	auto const mine = issueFor(_me);
	auto const& memory = getSystemHeapMemoryManager();
	auto const before = memory.size();
	auto client = connect(&mine);
	auto connection = asio::local::stream_protocol::socket{_iocontext};
#if defined(__linux__)
	ASSERT_TRUE(succeeds(_iocontext, [&](auto handler) { backend.async_accept(connection, handler); }));
	connection.close();	 // It was offered the connection
#endif
	ASSERT_TRUE(succeeds(_iocontext, [&](auto handler) { backend.async_accept(connection, handler); }));

	// More in both directions than the system keeps, with sizes that fit neither records nor buffers
	auto const makeContent = [](size_t step) {
		auto content = std::vector<char>(16 * 1024 * 1024 + 77);
		for (size_t i = 0; i < content.size(); ++i) {
			content[i] = static_cast<char>(i * step + i / 251);
		}
		return content;
	};
	auto const requests = makeContent(7);
	auto const responses = makeContent(13);
	auto areSent = 0;
	auto const onSent = [&](asio::error_code const& ec, size_t) { areSent += !ec; };
	asio::async_write(client.stream(), asio::buffer(requests), onSent);
	asio::async_write(connection, asio::buffer(responses), onSent);
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{300});
	EXPECT_EQ(0, areSent);
	EXPECT_GT(before + 2 * (impl::GatewaySession::CopySize + 2 * impl::TlsRecord::MaxSize), memory.size());

	auto areReceived = 0;
	auto const onReceived = [&](asio::error_code const& ec, size_t) { areReceived += !ec; };
	auto atBackend = std::vector<char>(requests.size());
	auto atClient = std::vector<char>(responses.size());
	asio::async_read(connection, asio::buffer(atBackend), onReceived);
	asio::async_read(client.stream(), asio::buffer(atClient), onReceived);
	EXPECT_TRUE(runUntil(_iocontext, [&] { return areSent == 2 && areReceived == 2; }, std::chrono::seconds{30}));
	EXPECT_TRUE(requests == atBackend);
	EXPECT_TRUE(responses == atClient);
	EXPECT_GT(before + impl::GatewaySession::CopySize, memory.size());  // Nothing is kept for an idle client
}

TEST_F(TestForwarding, lastWordsOfEachSideArrive) {
	auto backend = asio::local::stream_protocol::acceptor{_iocontext, {_forwardTo + '/' + _me}, false};
	listen();
	auto const mine = issueFor(_me);
	auto const content = std::vector<char>(3 * 1024 * 1024 + 77, 'x');
	for (auto const isClientFirst : {true, false}) {
		auto client = connect(&mine);
		auto connection = asio::local::stream_protocol::socket{_iocontext};
#if defined(__linux__)
		ASSERT_TRUE(succeeds(_iocontext, [&](auto handler) { backend.async_accept(connection, handler); }));
		connection.close();	 // It was offered the connection
#endif
		ASSERT_TRUE(succeeds(_iocontext, [&](auto handler) { backend.async_accept(connection, handler); }));

		// Whoever sends leaves at once, before the other one begins to receive
		auto received = std::vector<char>{};
		auto end = std::optional<asio::error_code>{};
		auto const onEnd = [&](asio::error_code const& ec, size_t) { end = ec; };
		if (isClientFirst) {
			asio::async_write(client.stream(), asio::buffer(content), [&](asio::error_code const&, size_t) {
				client.disconnect();
			});
		} else {
			asio::async_write(connection, asio::buffer(content), [&](asio::error_code const&, size_t) {
				connection.close();
			});
		}
		runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{50});
		if (isClientFirst) {
			asio::async_read(connection, asio::dynamic_buffer(received), onEnd);
		} else {
			asio::async_read(client.stream(), asio::dynamic_buffer(received), onEnd);
		}
		EXPECT_TRUE(runUntil(_iocontext, [&] { return end.has_value(); }));
		EXPECT_EQ(content.size(), received.size()) << isClientFirst;
	}
	EXPECT_TRUE(runUntil(_iocontext, [&] { return _apsio.takeStats().sessions == 0; }));
}

TEST_F(TestForwarding, needsTls) {
	auto config = Server::Config{};
	config.forwardTo = _forwardTo;
	EXPECT_TRUE(_apsio.listen(DialString{kProtocolTCP, "127.0.0.1", "0"}, mv(config)).isError());
}


//----------------------------------------------------------------------------------------------------------------------
// Configuration
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestTls, endpointAndSettingsMustMatch) {
	EXPECT_TRUE(_apsio.listen(DialString{kProtocolTLS, "127.0.0.1", "0"}, Server::Config{}).isError());

	auto config = Server::Config{};
	config.tls = TlsConfig{_tls};
	EXPECT_TRUE(_apsio.listen(DialString{kProtocolTCP, "127.0.0.1", "0"}, mv(config)).isError());

	EXPECT_TRUE(tryListen().isOk());
}

TEST_F(TestTls, settingsThatCanNotBeEnforcedAreRefused) {
	auto const good = _tls;
	auto const isRefused = [&](auto const& change) {
		_tls = good;
		change(_tls);
		return tryListen().isError();
	};

	std::ofstream{file("garbage")} << "garbage";
	std::ofstream{file("empty")} << "";
	issueFor(_me).writeTo(file("other.crt"), file("other.key"));
	auto otherType = issueFor(_me);
	otherType.key.reset(EVP_RSA_gen(2048));
	otherType.writeTo(file("ignored.crt"), file("rsa.key"));
	_server.writeTo(file("ignored.crt"), file("locked.key"), "passphrase");

	for (auto const& bad : {std::string{}, file("missing"), file("garbage"), file("empty")}) {
		EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.certificateChainFile = bad; })) << bad;
		EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.privateKeyFile = bad; })) << bad;
		EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.userAuthoritiesFile = bad; })) << bad;
		if (!bad.empty()) {
			EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.revocationListFile = bad; })) << bad;
		}
	}
	EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.pinnedKeysFile = file("missing"); }));
	EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.pinnedKeysFile = file("garbage"); }));

	EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.privateKeyFile = file("other.key"); }));  // Of another certificate
	EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.privateKeyFile = file("rsa.key"); }));
	EXPECT_TRUE(isRefused([&](TlsConfig& tls) { tls.privateKeyFile = file("locked.key"); }));  // And does not ask
	EXPECT_TRUE(isRefused([](TlsConfig& tls) { tls.userDomain.clear(); }));
	EXPECT_TRUE(isRefused([](TlsConfig& tls) { tls.userAuthoritiesFile.clear(); tls.userDomain.clear(); }));
}

TEST_F(TestTls, listOfKeysMustBeWellFormed) {
	auto const digest = pki::issue(pki::Spec{}).keyDigest();
	auto const isAccepted = [&](std::string const& content) {
		std::ofstream{file("keys")} << content;
		_tls.pinnedKeysFile = file("keys");
		return tryListen().isOk();
	};

	EXPECT_TRUE(isAccepted(""));
	EXPECT_TRUE(isAccepted("  " + digest + "  alice  \n"));
	EXPECT_FALSE(isAccepted(digest + "\n"));
	EXPECT_FALSE(isAccepted(digest + " alice bob\n"));
	EXPECT_FALSE(isAccepted(digest.substr(1) + " alice\n"));
	EXPECT_FALSE(isAccepted("x" + digest.substr(1) + " alice\n"));
	EXPECT_FALSE(isAccepted(digest + " alice\n" + digest + " bob\n"));
}


#if defined(__linux__)

//----------------------------------------------------------------------------------------------------------------------
// Connections that a gateway hands over
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestForwarding, serverWithTooManyClientsIsTriedAgain) {
	auto backend = asio::local::stream_protocol::acceptor{_iocontext, asio::local::stream_protocol{}};
	auto const address = asio::local::stream_protocol::endpoint{_forwardTo + '/' + _me};
	backend.bind(address);
	backend.listen(1);
	std::vector<asio::local::stream_protocol::socket> others;
	for (asio::error_code ec; !ec && others.size() < 10;) {
		auto& other = others.emplace_back(_iocontext, asio::local::stream_protocol{});
		other.non_blocking(true);
		ec.assign(::connect(other.native_handle(), address.data(), static_cast<socklen_t>(address.size())) ? errno : 0,
				  asio::error::get_system_category());
	}
	ASSERT_GT(10U, others.size());

	listen();
	auto const mine = issueFor(_me);
	auto client = connect(&mine);
	runUntil(_iocontext, [] { return false; }, std::chrono::milliseconds{200});
	EXPECT_EQ(1U, _apsio.takeStats().sessions);

	auto connection = asio::local::stream_protocol::socket{_iocontext};
	for (size_t i = 0; i < others.size(); ++i) {  // The last one of the others did not get in, but the gateway does
		connection = asio::local::stream_protocol::socket{_iocontext};
		ASSERT_TRUE(succeeds(_iocontext, [&](auto handler) { backend.async_accept(connection, handler); })) << i;
	}
	auto offer = impl::HandOverMessage;
	offer.fill('x');
	EXPECT_TRUE(succeeds(_iocontext, [&](auto handler) { asio::async_read(connection, asio::buffer(offer), handler); }));
	EXPECT_EQ(impl::HandOverMessage, offer);
}

TEST_P(TestForwardingTo, gatewayKeepsNothingWhileAClientIsIdle) {
	serve(_me);
	listen();
	auto const mine = issueFor(_me);
	auto const& memory = getSystemHeapMemoryManager();
	auto const before = memory.size();
	{
		auto client = connect(&mine);
		ASSERT_EQ(Outcome::Attached, client.attach(_me));
		EXPECT_GT(before + impl::GatewaySession::CopySize, memory.size());
		EXPECT_TRUE(client.isAlive());
	}
	EXPECT_TRUE(runUntil(_iocontext, [&] { return memory.size() <= before; }));
}

TEST_P(TestForwardingTo, clientCanLeaveWhenItHasReadAll) {
	std::filesystem::create_directory(file("disk"));
	std::ofstream{file("disk/large")} << std::string(2 * LargeMessage, 'x');
	auto maybeDriver = kasofs::HostFS::make(asView(file("disk")));
	ASSERT_TRUE(maybeDriver.isOk());
	auto const maybeId = _vfs.registerFilesystem(maybeDriver.moveResult());
	ASSERT_TRUE(maybeId.isOk());
	ASSERT_TRUE(_vfs.mount(_vfs.rootId(), "disk", *maybeId).isOk());
	serve(_me);
	listen();

	auto const mine = issueFor(_me);
	for (int i = 0; i < 5; ++i) {
		auto client = connect(&mine);
		ASSERT_EQ(Outcome::Attached, client.attach(_me, LargeMessage, "/disk"));
		ASSERT_TRUE(client.open("large"));
		leaveWhileServed(client);
	}
	EXPECT_EQ(Outcome::Attached, attachWith(mine, _me));
}

TEST_P(TestForwardingTo, keysCanBeChanged) {
	serve(_me);
	listen();
	auto const mine = issueFor(_me);
	auto client = connect(&mine);
	ASSERT_EQ(Outcome::Attached, client.attach(_me));
	EXPECT_TRUE(client.isAlive());
	ASSERT_EQ(1, SSL_key_update(client.ssl(), SSL_KEY_UPDATE_NOT_REQUESTED));  // Any kernel can go on with its own
	EXPECT_TRUE(client.isAlive());
	EXPECT_TRUE(client.isAlive());
}

/// What a client sends together with the end of the handshake is handed over too
TEST_P(TestForwardingTo, earlyRequestIsServed) {
	serve(_me);
	listen();
	for (size_t const pieceSize : {13, 100000}) {
		auto client = PiecewiseClient{_iocontext, _port, file("ca.crt"), issueFor(_me)};
		ASSERT_TRUE(client.shakeHands());
		client.add(styxe::Request::Version{8192, styxe::kProtocolVersion});
		client.add(styxe::Request::Attach{RootFid, styxe::kNoFID, asView(_me), ""});
		ASSERT_TRUE(client.sendInPieces(pieceSize));
		EXPECT_EQ(styxe::messageCodeOf<styxe::Response::Version>(), client.receiveResponse());
		EXPECT_EQ(styxe::messageCodeOf<styxe::Response::Attach>(), client.receiveResponse());
	}
}

TEST_F(TestForwarding, onlyWholeOffersAreTaken) {
	_takesConnections = true;
	serve(_me);
	auto acceptor = asio::ip::tcp::acceptor{_iocontext, {asio::ip::address_v4::loopback(), 0}};
	auto client = asio::ip::tcp::socket{_iocontext};
	client.connect(acceptor.local_endpoint());

	struct Offer {
		int				descriptor;
		impl::TlsCipher	cipher;
		uint32			toldSize;
		size_t			arrivedSize;
		bool			isTaken;
	};
	auto const connection = client.native_handle();
	auto const good = impl::TlsCipher::Aes128Gcm;
	auto const arrived = std::vector<byte>(impl::TlsRecord::MaxSize + 1);
	for (auto const& offer : {Offer{connection, good, 100, 100, true},
							  Offer{connection, good, impl::TlsRecord::MaxSize, impl::TlsRecord::MaxSize, true},
							  Offer{STDIN_FILENO, good, 0, 0, false},
							  Offer{connection, static_cast<impl::TlsCipher>(3), 0, 0, false},
							  Offer{connection, good, 100, 99, false},
							  Offer{connection, good, 0xffffffff, 0, false},
							  Offer{connection, good, impl::TlsRecord::MaxSize + 1, arrived.size(), false}}) {
		auto gateway = asio::local::stream_protocol::socket{_iocontext};
		gateway.connect({_forwardTo + '/' + _me});
		auto secrets = impl::TlsSecrets{};
		secrets.cipher = offer.cipher;
		secrets.arrivedSize = offer.toldSize;
		ASSERT_FALSE(impl::sendConnection(gateway.native_handle(), offer.descriptor, secrets,
										  wrapMemory(arrived.data(), offer.arrivedSize)));
		char answer = 0;
		auto const outcome = outcomeOf(_iocontext, [&](auto handler) {
			gateway.async_read_some(asio::buffer(&answer, 1), handler);
		});
		ASSERT_TRUE(outcome);
		EXPECT_EQ(offer.isTaken, !*outcome) << offer.toldSize;
	}
}

#endif  // __linux__
