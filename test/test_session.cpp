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
 *	@file test/test_session.cpp
 *	@brief		9P sessions: create, wstat and remove, end to end over a Unix socket
 ******************************************************************************/
#include "apsio/server.hpp"    // Class being tested.

#include "asio_utils.hpp"
#include "session.hpp"
#include "authFile.hpp"
#include "buffers.hpp"
#ifndef _WIN32
#include "deviceFs.hpp"
#endif
#include "hostUser.hpp"
#include "recordedLog.hpp"
#include "recordedMetrics.hpp"
#include "tempDirectory.hpp"
#include "testServer.hpp"
#include "threadPool.hpp"

#if defined(__linux__)
#include <kasofs/extras/hostDriver.hpp>
#endif
#include <kasofs/extras/ramfsDriver.hpp>
#include <styxe/styxe.hpp>

#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>
#include <asio/read.hpp>
#include <asio/write.hpp>

#include <gtest/gtest.h>

#include <algorithm>  // std::count, std::find, std::min
#include <chrono>
#include <condition_variable>
#include <cstdlib>  // std::system
#include <filesystem>
#include <fstream>
#include <future>
#include <initializer_list>
#include <map>
#include <memory>
#include <mutex>
#include <new>  // std::bad_alloc
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <sys/resource.h>  // setrlimit
#include <sys/socket.h>  // socketpair
#include <sys/stat.h>  // chmod
#include <unistd.h>  // dup
#endif


using namespace Solace;
using namespace apsio;


namespace /*anonymous*/ {

#if defined(__SANITIZE_ADDRESS__)
[[maybe_unused]] constexpr bool IsSanitized = true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
[[maybe_unused]] constexpr bool IsSanitized = true;
#else
[[maybe_unused]] constexpr bool IsSanitized = false;
#endif
#else
[[maybe_unused]] constexpr bool IsSanitized = false;
#endif

constexpr styxe::Fid RootFid = 1;
constexpr uint32 DirBit = static_cast<uint32>(styxe::DirMode::DIR);
constexpr styxe::size_type MaxMessageSize = 8192;

kasofs::User const Owner{1, 1};
kasofs::User const Other{2, 2};
kasofs::User const Stranger{3999999, 3999998};  // Ids that no host account is expected to have


/// Users known to the test server, authenticated without an exchange of messages.
struct TestUsers final : public Auth::Strategy {
	apsio::Result<kasofs::User>
	authenticate(Auth::Claim const& claim) override {
		if (claim.uname.equals("owner")) return Ok(Owner);
		if (claim.uname.equals("other")) return Ok(Other);
		if (claim.uname.equals("stranger")) return Ok(Stranger);

		return makeError(GenericError::PERM, "auth");
	}
};


/**
 * A toy mechanism to test exchanges with: the server sends a challenge, "<number>?", that is different each time, and
 * the client proves to be "owner" by sending it back after the password. This is not how to do it for real.
 */
struct ChallengeUsers final : public Auth::Strategy {
	struct Challenge final : public Auth::Exchange {
		Challenge(uint32 number, bool isKnownUser)
			: _challenge{std::to_string(number) + "?"}
			, _isKnownUser{isKnownUser}
		{}

		apsio::Result<size_type>
		read(MutableMemoryView dest) override {
			auto const size = std::min<size_type>(dest.size(), _challenge.size() - _sent);
			EXPECT_TRUE(dest.write(wrapMemory(_challenge.data() + _sent, size)).isOk());
			_sent += size;
			return Ok(size_type{size});
		}

		apsio::Result<size_type>
		write(MemoryView data) override {
			_proof.append(static_cast<char const*>(data.dataAddress()), data.size());
			auto const expected = "password" + _challenge;
			if (_proof.size() < expected.size()) {
				return Ok(size_type{data.size()});
			}
			if (_proof != expected || !_isKnownUser) {
				return makeError(GenericError::PERM, "wrong proof");
			}

			_user = Owner;
			return Ok(size_type{data.size()});
		}

		Optional<kasofs::User> user() const noexcept override { return _user; }

	private:
		std::string				_challenge;
		std::string				_proof;
		size_type				_sent{0};
		bool					_isKnownUser;
		Optional<kasofs::User>	_user;
	};

	apsio::Result<std::unique_ptr<Auth::Exchange>>
	begin(Auth::Claim const& claim) override {
		std::unique_ptr<Auth::Exchange> exchange = std::make_unique<Challenge>(_next++, claim.uname.equals("owner"));
		return apsio::Result<std::unique_ptr<Auth::Exchange>>{types::okTag, mv(exchange)};
	}

private:
	uint32 _next{1};
};


/// Version without the promises that a client asks for with it.
StringView dialectOf(StringView version) {
	auto const maybePromises = version.indexOf('+');
	return maybePromises ? version.substring(0, *maybePromises) : version;
}


/// A 9P client that speaks to the test server over a Unix socket, one request at a time.
struct Client {
	Client(TestLoop& iocontext, std::string const& socketPath, StringView version = styxe::kProtocolVersion,
		   styxe::size_type maxMessageSize = MaxMessageSize)
		: _iocontext{iocontext}
		, _socket{iocontext}
		, _version{version}
		, _parser{styxe::createResponseParser(dialectOf(version), maxMessageSize - styxe::headerSize()).moveResult()}
		, _responseBuffer(maxMessageSize)
	{
		_socket.connect(asio::local::stream_protocol::endpoint{socketPath});
#if defined(__APPLE__)
		// Otherwise 8 KiB, and a larger request waits for ever for the server, which runs on the same thread
		_socket.set_option(asio::socket_base::send_buffer_size{1024 * 1024});
#endif
	}

	/// Send a request and wait for the server to respond. Views in the response point into this client.
	template <typename Request>
	styxe::ResponseMessage call(Request const& request) {
		auto const tag = post(request);
		auto response = receive();
		if (_receivedTag != tag) {
			throw std::runtime_error("response to another request");
		}
		return response;
	}

	/// Send a request without waiting for the response.
	/// @return Tag of the request.
	template <typename Request>
	styxe::Tag post(Request const& request) {
		auto requestWriter = ByteWriter{wrapMemory(_requestBuffer)};
		// A session resumption, like a version request, is sent without a tag
		constexpr bool hasNoTag = std::is_same_v<Request, styxe::_9P2000E::Request::Session>;
		auto const tag = hasNoTag ? styxe::kNoTag : ++_tag;
		auto messageWriter = styxe::RequestWriter{requestWriter, tag};
		messageWriter << request;
		if (!messageWriter.finish()) {
			throw std::runtime_error("request does not fit into a message");
		}
		asio::write(_socket, asio_buffer(requestWriter.viewWritten()));
		return tag;
	}

	/// Send a request in pieces, with pauses in between in which the server works.
	/// @return False if the server closes the connection meanwhile.
	template <typename Request>
	bool postSlowly(Request const& request, size_t pieceSize, std::chrono::milliseconds pause) {
		auto buffer = std::vector<byte>(_messageSize);
		auto requestWriter = ByteWriter{wrapMemory(buffer.data(), buffer.size())};
		auto messageWriter = styxe::RequestWriter{requestWriter, ++_tag};
		messageWriter << request;
		auto const message = requestWriter.viewWritten();
		for (size_t sent = 0; sent < message.size(); sent += pieceSize) {
			auto const piece = message.slice(sent, std::min<size_t>(sent + pieceSize, message.size()));
			auto ec = asio::error_code{};
			asio::write(_socket, asio_buffer(piece), ec);
			if (ec) {
				return false;
			}
			auto const nextAt = std::chrono::steady_clock::now() + pause;
			while (std::chrono::steady_clock::now() < nextAt) {
				_iocontext.restart();
				_iocontext.run_one_until(nextAt);
			}
		}
		return true;
	}

	/// Tag of the response received last.
	styxe::Tag receivedTag() const noexcept { return _receivedTag; }

	/// Whether the server has sent something.
	bool hasResponse() const { return _socket.available() > 0; }

	/// Use the tag for the next request.
	void setNextTag(styxe::Tag tag) noexcept { _tag = tag - 1; }

	/// Wait for a response to any request.
	styxe::ResponseMessage receive() {
		// The server runs on this thread: let it work until a response arrives.
		for (int i = 0; i < 1000 && _socket.available() < styxe::headerSize(); ++i) {
			_iocontext.run_one_for(std::chrono::milliseconds{5});
		}
		if (_socket.available() < styxe::headerSize()) {
			throw std::runtime_error("no response from the server");
		}

		auto response = wrapMemory(_responseBuffer.data(), _responseBuffer.size());
		asio::read(_socket, asio_buffer(response.slice(0, styxe::headerSize())));
		auto headerReader = ByteReader{response.slice(0, styxe::headerSize())};
		auto const header = styxe::parseMessageHeader(headerReader).unwrap();
		_receivedTag = header.tag;
		if (header.messageSize > _messageSize) {
			throw std::runtime_error("response is larger than negotiated");
		}

		auto const payload = response.slice(styxe::headerSize(), header.messageSize);
		readAll(payload);
		auto payloadReader = ByteReader{payload};

		return _parser.parseResponse(header, payloadReader).moveResult();
	}

	/// Send a request the server must not answer, and tell whether the server closed the connection for it.
	template <typename Request>
	bool isClosedBy(Request const& request) {
		auto requestWriter = ByteWriter{wrapMemory(_requestBuffer)};
		auto messageWriter = styxe::RequestWriter{requestWriter, ++_tag};
		messageWriter << request;
		asio::write(_socket, asio_buffer(requestWriter.viewWritten()));

		return isClosed();
	}

	/// Send bytes that are not a whole request.
	void send(MemoryView data) {
		asio::write(_socket, asio_buffer(data));
	}

	/// Wait for the server to close the connection. False if it does not, or if it sends something.
	bool isClosed() {
		_socket.non_blocking(true);
		for (int i = 0; i < 1000; ++i) {
			_iocontext.run_one_for(std::chrono::milliseconds{5});

			asio::error_code ec;
			byte probe;
			auto const bytesRead = _socket.read_some(asio::buffer(&probe, 1), ec);
			if (ec == asio::error::eof || ec == asio::error::connection_reset ||
				ec == asio::error::connection_aborted) {
				return true;  // Closed without a response
			}
			if (!ec && bytesRead > 0) {
				return false;  // The server responded
			}
		}

		return false;
	}

	/// Negotiate the client's protocol version.
	styxe::ResponseMessage negotiate(StringView version, styxe::size_type messageSize = MaxMessageSize) {
		_messageSize = messageSize;
		auto response = call(styxe::Request::Version{messageSize, version});
		if (auto const negotiated = std::get_if<styxe::Response::Version>(&response)) {
			_messageSize = negotiated->msize;
		}

		return response;
	}

	/// Negotiate the protocol version and attach RootFid to the tree 'aname' names, as the given user.
	styxe::ResponseMessage attach(StringView uname, StringView aname = {}, styxe::size_type messageSize = MaxMessageSize) {
		auto version = negotiate(_version, messageSize);
		auto const negotiated = std::get_if<styxe::Response::Version>(&version);
		if (!negotiated || !(negotiated->version == _version)) {
			throw std::runtime_error("version");
		}

		// 9P2000.u and 9P2000.L attach with a numeric user id too
		if (_version == styxe::_9P2000U::kProtocolVersion || _version.startsWith(styxe::_9P2000L::kProtocolVersion)) {
			return call(styxe::_9P2000U::Request::Attach{{RootFid, styxe::kNoFID, uname, aname},
														 styxe::_9P2000U::kNonUid});
		}

		return call(styxe::Request::Attach{RootFid, styxe::kNoFID, uname, aname});
	}

	styxe::ResponseMessage walk(styxe::Fid fid, styxe::Fid newFid, StringView name = {}) {
		return name.empty()
				? walkPath(fid, newFid, {})
				: walkPath(fid, newFid, {name});
	}

	styxe::ResponseMessage walkPath(styxe::Fid fid, styxe::Fid newFid, std::initializer_list<StringView> names) {
		byte pathBuffer[512];
		return call(walkRequest(pathBuffer, fid, newFid, names));
	}

	/// Send a walk without waiting for the response.
	styxe::Tag postWalk(styxe::Fid fid, styxe::Fid newFid, std::initializer_list<StringView> names) {
		byte pathBuffer[512];
		return post(walkRequest(pathBuffer, fid, newFid, names));
	}

	/// Stat of the file that 'fid' names.
	styxe::Stat stat(styxe::Fid fid) {
		auto response = call(styxe::Request::Stat{fid});
		if (auto stat = std::get_if<styxe::Response::Stat>(&response)) {
			return stat->data;
		}

		throw std::runtime_error("stat");
	}

#ifndef _WIN32
	/// Did the failed accept drop the queued connection? Do not run the retry timer while checking.
	bool wasDropped() {
		char probe{};
		auto const count = ::recv(_socket.native_handle(), &probe, 1, MSG_PEEK | MSG_DONTWAIT);

		return count == 0 || (count < 0 && errno == ECONNRESET);
	}
#endif  // _WIN32

	/// Close the connection, whatever the server is sending.
	void disconnect() { _socket.close(); }

private:
	/// Read data that may not fit into the buffers of the socket: the server has to send the rest meanwhile.
	void readAll(MutableMemoryView dest) {
		for (int i = 0; i < 100000 && !dest.empty(); ++i) {
			if (_socket.available() == 0) {
				_iocontext.run_one_for(std::chrono::milliseconds{5});
				continue;
			}
			auto const size = _socket.read_some(asio_buffer(dest));
			dest = dest.slice(size, dest.size());
		}
		if (!dest.empty()) {
			throw std::runtime_error("the rest of a response is missing");
		}
	}

	/// A walk whose path is kept in 'pathBuffer'.
	template <size_t N>
	static styxe::Request::Walk
	walkRequest(byte (&pathBuffer)[N], styxe::Fid fid, styxe::Fid newFid, std::initializer_list<StringView> names) {
		auto pathWriter = ByteWriter{wrapMemory(pathBuffer)};
		auto encoder = styxe::Encoder{pathWriter};
		for (auto name : names) {
			encoder << name;
		}

		auto const nSegments = static_cast<styxe::WalkPath::size_type>(names.size());
		return styxe::Request::Walk{{fid, newFid}, styxe::WalkPath{nSegments, pathWriter.viewWritten()}};
	}

	TestLoop&					_iocontext;
	asio::local::stream_protocol::socket	_socket;
	StringView							_version;
	styxe::ResponseParser				_parser;
	styxe::Tag							_tag{0};
	styxe::Tag							_receivedTag{0};
	styxe::size_type					_messageSize{MaxMessageSize};

	byte				_requestBuffer[MaxMessageSize];
	std::vector<byte>	_responseBuffer;
};


/// Name of a host account, as the server should report it: the account name, or the id as a number.
std::string expectedUserName(uint32 uid) {
	return accountName(uid).value_or(std::to_string(uid));
}

std::string expectedGroupName(uint32 gid) {
	return groupAccountName(gid).value_or(std::to_string(gid));
}

std::string asString(StringView view) {
	return std::string{view.data(), view.size()};
}


bool isError(styxe::ResponseMessage const& response) {
	return std::holds_alternative<styxe::Response::Error>(response);
}

template <typename T>
bool is(styxe::ResponseMessage const& response) {
	return std::holds_alternative<T>(response);
}


/// A wstat request that changes nothing: every field holds 9P's "don't touch" value.
styxe::Stat dontTouch() {
	styxe::Stat stat;
	stat.type = static_cast<uint16>(~0U);
	stat.dev = ~0U;
	stat.qid = styxe::Qid{~uint64{0}, ~0U, static_cast<byte>(~0U)};
	stat.mode = ~0U;
	stat.atime = ~0U;
	stat.mtime = ~0U;
	stat.length = ~uint64{0};
	stat.size = styxe::DirListingWriter::sizeStat(stat);

	return stat;
}

styxe::Request::WStat wstat(styxe::Fid fid, styxe::Stat stat) {
	stat.size = styxe::DirListingWriter::sizeStat(stat);
	return styxe::Request::WStat{fid, stat};
}


/// Driver of files that can be opened, but not used: reading fails with an error or runs out of memory.
struct BrokenFs final : public kasofs::Filesystem {
	static constexpr NodeType FailingRead = 1;
	static constexpr NodeType ThrowingRead = 2;

	kasofs::FilePermissions defaultFilePermissions(NodeType) const noexcept override { return {0666}; }

	kasofs::Result<kasofs::INode>
	createNode(NodeType type, kasofs::User owner, kasofs::FilePermissions perms) override {
		return Ok(kasofs::INode{type, owner, perms});
	}
	kasofs::Result<void> destroyNode(kasofs::INode&) override { return Ok(); }
	kasofs::Result<OpenFID> open(kasofs::INode&, kasofs::Permissions) override { return Ok(OpenFID{0}); }
	kasofs::Result<void> close(OpenFID, kasofs::INode&) override { return Ok(); }

	kasofs::Result<size_type> read(OpenFID, kasofs::INode& node, size_type, MutableMemoryView dest) override {
		if (node.nodeTypeId == ThrowingRead) {
			throw std::bad_alloc{};
		}

		dest.fill(0xAA);  // A driver may use the space before it fails
		return makeError(GenericError::NOSPC, "broken");
	}
	kasofs::Result<size_type> write(OpenFID, kasofs::INode&, size_type, MemoryView) override {
		return makeError(GenericError::NOSPC, "broken");
	}
	kasofs::Result<size_type> seek(OpenFID, kasofs::INode&, size_type offset, SeekDirection) override {
		return Ok(size_type{offset});
	}
};


/// Driver of files on a disk that is as slow as a test needs. All I/O waits until the test lets its offset pass.
struct SlowFs : public kasofs::Filesystem {
	static constexpr size_type FailingOffset = 1000;
	static constexpr size_type ThrowingOffset = 1001;
	static constexpr size_type SyncOffset = 1002;  //!< Stands for a sync in what happens on the disk

	/// What happens on the disk. It is used by several threads.
	struct Disk {
		void release(std::initializer_list<size_type> offsets) {
			{
				auto const lock = std::lock_guard{_mutex};
				_released.insert(offsets);
			}
			_changed.notify_all();
		}

		void access(size_type offset) {
			auto lock = std::unique_lock{_mutex};
			_begun.insert(offset);
			_changed.notify_all();
			_changed.wait(lock, [&]() { return _released.count(offset) > 0; });
		}

		/// Wait for a thread to begin with an access.
		void waitFor(size_type offset) {
			auto lock = std::unique_lock{_mutex};
			ASSERT_TRUE(_changed.wait_for(lock, std::chrono::seconds{10}, [&]() { return _begun.count(offset) > 0; }));
		}

		bool hasBegun(size_type offset) {
			auto const lock = std::lock_guard{_mutex};
			return _begun.count(offset) > 0;
		}

	private:
		std::mutex				_mutex;
		std::condition_variable	_changed;
		std::set<size_type>		_begun;
		std::set<size_type>		_released;
	};

	struct Content final : public kasofs::SharedContent {
		explicit Content(std::shared_ptr<Disk> slowDisk) : disk{mv(slowDisk)} {}

		kasofs::Result<size_type> read(size_type offset, MutableMemoryView dest) override {
			disk->access(offset);
			if (offset == ThrowingOffset) {
				throw std::runtime_error{"driver"};
			}
			if (offset == FailingOffset) {
				return makeError(GenericError::NOSPC, "slow");
			}
			dest.fill(static_cast<byte>('0' + offset));
			return Ok(size_type{dest.size()});
		}
		kasofs::Result<size_type> write(size_type offset, MemoryView src) override {
			disk->access(offset);
			return Ok(size_type{src.size()});
		}
		kasofs::Result<void> sync() override {
			disk->access(SyncOffset);
			return Ok();
		}

		std::shared_ptr<Disk>	disk;
	};

	explicit SlowFs(std::shared_ptr<Disk> slowDisk) : disk{mv(slowDisk)} {}

	kasofs::FilePermissions defaultFilePermissions(NodeType) const noexcept override { return {0666}; }
	kasofs::Result<kasofs::INode>
	createNode(NodeType type, kasofs::User owner, kasofs::FilePermissions perms) override {
		return Ok(kasofs::INode{type, owner, perms});
	}
	kasofs::Result<void> destroyNode(kasofs::INode&) override { return Ok(); }
	kasofs::Result<OpenFID> open(kasofs::INode&, kasofs::Permissions) override { return Ok(OpenFID{0}); }
	kasofs::Result<void> close(OpenFID, kasofs::INode&) override { return Ok(); }
	kasofs::Result<size_type> seek(OpenFID, kasofs::INode&, size_type offset, SeekDirection) override {
		return Ok(size_type{offset});
	}
	/// What the server's own thread does is told apart by its data.
	kasofs::Result<size_type> read(OpenFID, kasofs::INode&, size_type, MutableMemoryView dest) override {
		dest.fill('S');
		return Ok(size_type{dest.size()});
	}
	kasofs::Result<size_type> write(OpenFID, kasofs::INode&, size_type, MemoryView src) override {
		return Ok(size_type{src.size()});
	}
	kasofs::Result<std::shared_ptr<kasofs::SharedContent>> share(OpenFID) override {
		return kasofs::Result<std::shared_ptr<kasofs::SharedContent>>{types::okTag, std::make_shared<Content>(disk)};
	}

	std::shared_ptr<Disk>	disk;
};


/// Driver of large files that are in memory already, so that the server's thread can read them. Its data tells who did.
struct CachedFs final : public SlowFs {
	static constexpr size_type FileSize = 4 * 1024 * 1024;

	using SlowFs::SlowFs;

	kasofs::Result<kasofs::INode>
	createNode(NodeType type, kasofs::User owner, kasofs::FilePermissions perms) override {
		auto node = kasofs::INode{type, owner, perms};
		node.dataSize = FileSize;
		return Ok(mv(node));
	}

	kasofs::Result<Optional<size_type>>
	readAtOnce(OpenFID, size_type offset, MutableMemoryView dest) override {
		auto const size = std::min<size_type>(dest.size(), FileSize - std::min(offset, FileSize));
		dest.slice(0, size).fill('S');
		return Ok(Optional<size_type>{size});
	}
};


/// Size of all in-memory files of a test together.
constexpr uint32 RamFsCapacity = 64 * 1024;


struct TestSession : public ::testing::Test {
	static constexpr uint16 FileThreads = 2;

	/// @param sendsOnThread Whether the server has another thread to send large responses.
	explicit TestSession(bool sendsOnThread = false) {
		if (sendsOnThread) {
			_sendThread.emplace(1);
			_server.emplace(_iocontext, _vfs, getSystemHeapMemoryManager(),
							Workers{&_fileThreads, &*_sendThread});
		} else {
			_server.emplace(_iocontext, _vfs, getSystemHeapMemoryManager(), Workers{&_fileThreads, nullptr});
		}
	}

	void TearDown() override {
		server().terminate();
		_iocontext.poll();
	}

	/// Start listening. With 'createsFiles', a 9P create of a regular file makes a RamFS node.
	void listen(bool createsFiles = true) { listen(server(), createsFiles); }

	TestServer& server() noexcept { return *_server; }

	void listen(TestServer& server, bool createsFiles) {
		auto maybeRamFs = _vfs.registerFilesystem<kasofs::RamFS>(RamFsCapacity);
		ASSERT_TRUE(maybeRamFs.isOk());

		auto maybeEndpoint = tryParseDialString(StringView{_dialString.assign("unix:" + _socketPath).c_str()});
		ASSERT_TRUE(maybeEndpoint.isOk());

		Auth::Policy::ACL acl{{StringView{_allowedUser.c_str()}, "*"}, mv(_strategy)};
		auto maybePolicy = makeArrayOf<Auth::Policy::ACL>(mv(acl));
		ASSERT_TRUE(maybePolicy.isOk());

		auto config = mv(_config);
		config.authPolicy = Auth::Policy{maybePolicy.moveResult()};
		if (createsFiles) {
			config.newFileKind = Server::NodeKind{*maybeRamFs, kasofs::RamFS::kNodeType};
		}

		ASSERT_TRUE(server.listen(*maybeEndpoint, mv(config)).isOk());
	}

	/// Add a directory to the root.
	void createInVfs(StringView name) { ASSERT_TRUE(_vfs.createDirectory(_vfs.rootId(), name, Owner).isOk()); }

	/// Add a file of BrokenFs to the root.
	void createBroken(StringView name, kasofs::VfsNodeType type) {
		auto const maybeFs = _vfs.registerFilesystem<BrokenFs>();
		ASSERT_TRUE(maybeFs.isOk());
		ASSERT_TRUE(_vfs.mknode(_vfs.rootId(), name, *maybeFs, type, Owner, kasofs::FilePermissions{0666}).isOk());
	}

	/// Let the server do what is ready to be done, such as noticing that a client has disconnected.
	void runServer() {
#ifdef _WIN32  // Another thread tells of what has arrived, a moment later
		_iocontext.run_for(std::chrono::milliseconds{30});
#else
		for (int i = 0; i < 10; ++i) {
			_iocontext.poll();
		}
#endif
	}

	/// Begin an exchange and return the challenge read from it.
	static std::string
	challenge(Client& client, styxe::Fid afid, StringView uname = "owner", StringView aname = {}) {
		auto const auth = client.call(styxe::Request::Auth{afid, uname, aname});
		if (!std::holds_alternative<styxe::Response::Auth>(auth)) {
			throw std::runtime_error("auth");
		}
		return readAll(client, afid);
	}

	/// Read once from a fid. Empty if there is nothing or on error.
	static std::string
	readAll(Client& client, styxe::Fid fid, uint32 count = 64) {
		auto const response = client.call(styxe::Request::Read{fid, 0, count});
		auto const* read = std::get_if<styxe::Response::Read>(&response);
		return read
				? std::string{static_cast<char const*>(read->data.dataAddress()), read->data.size()}
				: std::string{};
	}

	/// Write to an exchange. False if it is refused.
	static bool
	prove(Client& client, styxe::Fid afid, std::string const& proof, uint64 offset = 0) {
		auto const response = client.call(styxe::Request::Write{{afid, offset}, wrapMemory(proof.data(), proof.size())});
		return std::holds_alternative<styxe::Response::Write>(response);
	}

	static bool
	attachWith(Client& client, styxe::Fid afid, StringView uname = "owner", StringView aname = {}) {
		auto const response = client.call(styxe::Request::Attach{RootFid, afid, uname, aname});
		return std::holds_alternative<styxe::Response::Attach>(response);
	}

	/// A client that has agreed on a version, but has not attached.
	Client
	connectUnattached() {
		auto client = Client{_iocontext, _socketPath};
		client.negotiate(styxe::kProtocolVersion);
		return client;
	}

	bool exists(StringView name) const { return _vfs.lookup(_vfs.rootId(), name).isSome(); }

	Client connect(StringView uname = "owner", StringView version = styxe::kProtocolVersion) {
		auto client = Client{_iocontext, _socketPath, version};
		if (!std::holds_alternative<styxe::Response::Attach>(client.attach(uname))) {
			throw std::runtime_error("attach");
		}
		return client;
	}

	/// A client whose messages can be larger than the buffers of a session.
	Client connectForLarge() {
		constexpr auto MessageSize = styxe::size_type{65536};
		auto client = Client{_iocontext, _socketPath, styxe::kProtocolVersion, MessageSize};
		if (!std::holds_alternative<styxe::Response::Attach>(client.attach("owner", {}, MessageSize))) {
			throw std::runtime_error("attach");
		}
		return client;
	}

	/// Create a file in the root as 'client', and clunk the fid used to create it.
	void createInRoot(Client& client, StringView name, uint32 perm = 0644) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 99)));
		ASSERT_TRUE(is<styxe::Response::Create>(
						client.call(styxe::Request::Create{99, name, perm, styxe::OpenMode::READ})));
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{99})));
	}

protected:
	TestLoop			_iocontext;
	kasofs::Vfs			_vfs{Owner, kasofs::FilePermissions{0755}};
	ThreadPool			_fileThreads{FileThreads};
	std::optional<ThreadPool>			_sendThread;
	std::optional<TestServer>			_server;

	TempDirectory		_directory;
	std::string			_socketPath{_directory.file("socket")};
	std::string			_dialString;
	std::unique_ptr<Auth::Strategy>	_strategy{std::make_unique<TestUsers>()};
	std::string			_allowedUser{"*"};  //!< The one rule of the server's policy is for this user
	Server::Config		_config;  //!< Configuration to listen with
};

}  // anonymous namespace


TEST_F(TestSession, logTellsWhoComesAndGoes) {
	auto log = RecordedLog{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, &log};
	testing::internal::CaptureStderr();
	listen(server, true);
	{
		auto client = connect();
		EXPECT_TRUE(log.has(LogLevel::Info, "Local connection from: "));
#ifdef _WIN32  // It does not tell who the peer is
		EXPECT_TRUE(log.has(LogLevel::Info, "Attach allowed: user 'owner' resource ''"));
#else
		EXPECT_TRUE(log.has(LogLevel::Info, "Attach allowed: user 'owner' resource '' peer uid "));
#endif
	}
	runServer();
	EXPECT_TRUE(log.has(LogLevel::Info, "Client disconnected. Clients now: 0"));
	EXPECT_FALSE(log.has(LogLevel::Debug, ""));

	server.terminate();
	EXPECT_EQ("", testing::internal::GetCapturedStderr());  // The library writes nothing itself
}


TEST_F(TestSession, logTellsWhoWasRefused) {
	auto log = RecordedLog{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, &log};
	listen(server, true);
	auto client = connectUnattached();

	// Neither can a name end the line, nor is it so long that the rest is missing
	auto const name = "eve\nAttach allowed: user 'owner'" + std::string(2000, 'x');
	EXPECT_FALSE(attachWith(client, styxe::kNoFID, StringView{name.data(), static_cast<uint32>(name.size())}));
	EXPECT_TRUE(log.has(LogLevel::Warning, "Attach denied: user 'eve?Attach allowed: user "));
#ifdef _WIN32  // It does not tell who the peer is
	EXPECT_TRUE(log.has(LogLevel::Warning, "x' resource ''"));
#else
	EXPECT_TRUE(log.has(LogLevel::Warning, "x' resource '' peer uid "));
#endif

	server.terminate();
}


TEST_F(TestSession, messagesAreLoggedIfWanted) {
	auto log = RecordedLog{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, &log};
	_config.logsMessages = true;
	listen(server, true);
	auto client = connect();

	EXPECT_TRUE(log.has(LogLevel::Debug, "TAttach"));
	EXPECT_TRUE(log.has(LogLevel::Debug, "RAttach"));

	server.terminate();
}


TEST_F(TestSession, requestsAreReported) {
	auto metrics = RecordedMetrics{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, nullptr, &metrics};
	listen(server, true);
	{
		auto client = connect();
		createInRoot(client, "file");
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "file")));
		ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::RDWR})));
		EXPECT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 0}, wrapMemory("hello", 5)})));
		EXPECT_EQ("hel", readAll(client, 2, 3));
		EXPECT_TRUE(isError(client.walk(RootFid, 3, "nothing")));
		runServer();
		EXPECT_EQ(1U, server.takeStats().sessions);
	}
	runServer();
	EXPECT_EQ(0U, server.takeStats().sessions);

	ASSERT_EQ(1U, metrics.of("TWrite").size());
	EXPECT_EQ(5U, metrics.of("TWrite")[0].bytesWritten);
	EXPECT_EQ(0U, metrics.of("TWrite")[0].bytesRead);
	ASSERT_EQ(1U, metrics.of("TRead").size());
	EXPECT_EQ(3U, metrics.of("TRead")[0].bytesRead);
	EXPECT_EQ(0U, metrics.of("TRead")[0].bytesWritten);

	auto const walks = metrics.of("TWalk");
	ASSERT_EQ(3U, walks.size());
	EXPECT_FALSE(walks[1].isError);
	EXPECT_TRUE(walks[2].isError);
	EXPECT_EQ(1U, metrics.of("TVersion").size());
	for (auto const& report : metrics.requests) {
		EXPECT_FALSE(report.usedThread);
		EXPECT_GT(report.total.count(), 0);
		EXPECT_LT(report.total, std::chrono::seconds{10});
		EXPECT_GT(report.sending.count(), 0);
		EXPECT_LE(report.sending, report.total);
		EXPECT_EQ(0, report.memoryWait.count());
	}

	EXPECT_EQ((std::vector{ClientEvent::Connected}), metrics.events);  // That it leaves is nothing special
	server.terminate();
}


TEST_F(TestSession, troubleWithClientsIsReported) {
	auto metrics = RecordedMetrics{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, nullptr, &metrics};
	_config.maxConnections = 1;
	_config.requestTimeout = std::chrono::milliseconds{50};
	listen(server, true);
	{
		auto client = connectUnattached();
		EXPECT_TRUE((Client{_iocontext, _socketPath}.isClosed()));
		EXPECT_EQ(1, metrics.count(ClientEvent::RefusedFull));
		EXPECT_FALSE(attachWith(client, styxe::kNoFID, "eve"));
		EXPECT_EQ(1, metrics.count(ClientEvent::LoginDenied));
		EXPECT_TRUE(client.isClosed());
		EXPECT_EQ(1, metrics.count(ClientEvent::TimedOut));
	}
	{
		auto client = connect();
		byte const illFormed[] = {1, 0, 0, 0, 116, 1, 0};
		client.send(wrapMemory(illFormed));
		EXPECT_TRUE(client.isClosed());
		EXPECT_EQ(1, metrics.count(ClientEvent::Failed));
	}
	EXPECT_EQ(2, metrics.count(ClientEvent::Connected));
	EXPECT_EQ(6U, metrics.events.size());

	server.terminate();
}


TEST_F(TestSession, requestsHaveNames) {
	EXPECT_TRUE(requestName(100).equals("TVersion"));
	EXPECT_TRUE(requestName(24).equals("Tgetattr"));  // 9P2000.L
	EXPECT_TRUE(requestName(styxe::messageCodeOf<styxe::_9P2000E::Request::ShortRead>()).equals("TShortRead"));
}


TEST_F(TestSession, createdFileIsOpenForIO) {
	listen();
	auto client = connect();

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	auto created = client.call(styxe::Request::Create{2, "notes", 0644, styxe::OpenMode::RDWR});
	ASSERT_TRUE(is<styxe::Response::Create>(created));
	EXPECT_EQ(static_cast<byte>(styxe::QidType::FILE), std::get<styxe::Response::Create>(created).qid.type);

	char const text[] = "hello";
	auto written = client.call(styxe::Request::Write{{2, 0}, wrapMemory(text, 5)});
	ASSERT_TRUE(is<styxe::Response::Write>(written));
	EXPECT_EQ(5U, std::get<styxe::Response::Write>(written).count);

	auto read = client.call(styxe::Request::Read{2, 0, 64});
	ASSERT_TRUE(is<styxe::Response::Read>(read));
	EXPECT_EQ(StringView{"hello"}, StringView{std::get<styxe::Response::Read>(read).data});

	// The fid now names the new file
	EXPECT_EQ(StringView{"notes"}, client.stat(2).name);
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));

	// And the file is in the tree
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "notes")));
}

TEST_F(TestSession, createDirectory) {
	listen();
	auto client = connect();

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	auto created = client.call(styxe::Request::Create{2, "dir", DirBit | 0755, styxe::OpenMode::READ});
	ASSERT_TRUE(is<styxe::Response::Create>(created));
	EXPECT_EQ(static_cast<byte>(styxe::QidType::DIR), std::get<styxe::Response::Create>(created).qid.type);

	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "dir")));
	EXPECT_NE(0U, client.stat(3).mode & DirBit);
}

TEST_F(TestSession, createDirectoryForWritingFails) {
	listen();
	auto client = connect();

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "dir", DirBit | 0755, styxe::OpenMode::RDWR})));
	EXPECT_TRUE(isError(client.walk(RootFid, 3, "dir")));
}

TEST_F(TestSession, createFileWithoutFileKindFails) {
	listen(false);
	auto client = connect();

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "notes", 0644, styxe::OpenMode::RDWR})));

	// Directories are still created
	EXPECT_TRUE(is<styxe::Response::Create>(
					client.call(styxe::Request::Create{2, "dir", DirBit | 0755, styxe::OpenMode::READ})));
}

TEST_F(TestSession, createExistingNameFails) {
	listen();
	auto client = connect();
	createInRoot(client, "notes");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "notes", 0644, styxe::OpenMode::RDWR})));
}

TEST_F(TestSession, createInvalidNameFails) {
	listen();
	auto client = connect();

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "..", 0644, styxe::OpenMode::RDWR})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "a/b", 0644, styxe::OpenMode::RDWR})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "", 0644, styxe::OpenMode::RDWR})));
}

TEST_F(TestSession, createInFileFails) {
	listen();
	auto client = connect();
	createInRoot(client, "notes");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "inner", 0644, styxe::OpenMode::RDWR})));
}

TEST_F(TestSession, createRequiresDirectoryWritePermission) {
	listen();
	auto client = connect("other");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "notes", 0644, styxe::OpenMode::RDWR})));
}

TEST_F(TestSession, createdFileThatCanNotBeOpenedIsNotLeftBehind) {
	listen();
	auto client = connect();

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(isError(client.call(styxe::Request::Create{2, "readonly", 0444, styxe::OpenMode::RDWR})));
	EXPECT_TRUE(isError(client.walk(RootFid, 3, "readonly")));
}

TEST_F(TestSession, wstatRenames) {
	listen();
	auto client = connect();
	createInRoot(client, "old");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "old")));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "old")));

	auto stat = dontTouch();
	stat.name = "new";
	ASSERT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, stat))));

	EXPECT_TRUE(isError(client.walk(RootFid, 4, "old")));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 4, "new")));

	// Every fid of the session that named the file has its new name
	EXPECT_EQ(StringView{"new"}, client.stat(2).name);
	EXPECT_EQ(StringView{"new"}, client.stat(3).name);
}

TEST_F(TestSession, wstatRenamesNonEmptyDirectory) {
	listen();
	auto client = connect();

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::Response::Create>(
					client.call(styxe::Request::Create{2, "dir", DirBit | 0755, styxe::OpenMode::READ})));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "dir")));  // Fid 2 is open: walk from the root
	ASSERT_TRUE(is<styxe::Response::Create>(client.call(styxe::Request::Create{3, "file", 0644, styxe::OpenMode::READ})));

	auto stat = dontTouch();
	stat.name = "renamed";
	ASSERT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, stat))));

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 4, "renamed")));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(4, 5, "file")));
}

TEST_F(TestSession, wstatRenameOntoExistingNameFails) {
	listen();
	auto client = connect();
	createInRoot(client, "a");
	createInRoot(client, "b");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "a")));
	auto stat = dontTouch();
	stat.name = "b";
	stat.mode = 0600;
	EXPECT_TRUE(isError(client.call(wstat(2, stat))));

	// Nothing changed: wstat is all or nothing
	EXPECT_EQ(StringView{"a"}, client.stat(2).name);
	EXPECT_EQ(0644U, client.stat(2).mode & 0777);
}

TEST_F(TestSession, wstatRootCanNotBeRenamed) {
	listen();
	auto client = connect();

	auto stat = dontTouch();
	stat.name = "root";
	EXPECT_TRUE(isError(client.call(wstat(RootFid, stat))));
}

TEST_F(TestSession, wstatChangesModeAndMtime) {
	listen();
	auto client = connect();
	createInRoot(client, "notes");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	auto stat = dontTouch();
	stat.mode = 0600;
	stat.mtime = 12345;
	ASSERT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, stat))));

	auto const changed = client.stat(2);
	EXPECT_EQ(0600U, changed.mode & 0777);
	EXPECT_EQ(12345U, changed.mtime);
	EXPECT_EQ(StringView{"notes"}, changed.name);
}

TEST_F(TestSession, wstatThatChangesNothingIsOk) {
	listen();
	auto client = connect();
	createInRoot(client, "notes");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	EXPECT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, dontTouch()))));

	// Renaming to the same name is not a change either
	auto stat = dontTouch();
	stat.name = "notes";
	EXPECT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, stat))));
}

TEST_F(TestSession, wstatModeByNonOwnerFails) {
	listen();
	auto owner = connect();
	createInRoot(owner, "notes", 0666);

	auto other = connect("other");
	ASSERT_TRUE(is<styxe::Response::Walk>(other.walk(RootFid, 2, "notes")));
	auto stat = dontTouch();
	stat.mode = 0777;
	EXPECT_TRUE(isError(other.call(wstat(2, stat))));
}

TEST_F(TestSession, wstatFieldsThatCanNotChange) {
	listen();
	auto client = connect();
	createInRoot(client, "notes");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));

	auto dirBit = dontTouch();
	dirBit.mode = DirBit | 0755;
	EXPECT_TRUE(isError(client.call(wstat(2, dirBit))));

	auto owner = dontTouch();
	owner.uid = "someone";
	EXPECT_TRUE(isError(client.call(wstat(2, owner))));

	auto atime = dontTouch();
	atime.atime = 1;
	EXPECT_TRUE(isError(client.call(wstat(2, atime))));

	auto length = dontTouch();
	length.length = 100;
	EXPECT_TRUE(isError(client.call(wstat(RootFid, length))));  // A directory has no length to change
}

TEST_F(TestSession, removeClunksFidEvenIfItFails) {
	listen();
	auto owner = connect();
	createInRoot(owner, "notes");

	auto other = connect("other");
	ASSERT_TRUE(is<styxe::Response::Walk>(other.walk(RootFid, 2, "notes")));
	EXPECT_TRUE(isError(other.call(styxe::Request::Remove{2})));  // No write permission to the root

	// The fid is clunked and can be reused
	EXPECT_TRUE(isError(other.call(styxe::Request::Stat{2})));
	EXPECT_TRUE(is<styxe::Response::Walk>(other.walk(RootFid, 2, "notes")));
}

TEST_F(TestSession, removeDeletesFile) {
	listen();
	auto client = connect();
	createInRoot(client, "notes");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Remove>(client.call(styxe::Request::Remove{2})));
	EXPECT_TRUE(isError(client.walk(RootFid, 3, "notes")));
}

TEST_F(TestSession, fidFollowsRenameByAnotherSession) {
	listen();
	auto first = connect();
	createInRoot(first, "old");
	ASSERT_TRUE(is<styxe::Response::Walk>(first.walk(RootFid, 2, "old")));

	auto second = connect();
	ASSERT_TRUE(is<styxe::Response::Walk>(second.walk(RootFid, 2, "old")));
	auto stat = dontTouch();
	stat.name = "new";
	ASSERT_TRUE(is<styxe::Response::WStat>(second.call(wstat(2, stat))));

	// The first session's fid still names the file, by its new name
	EXPECT_EQ(StringView{"new"}, first.stat(2).name);
	ASSERT_TRUE(is<styxe::Response::Remove>(first.call(styxe::Request::Remove{2})));
	EXPECT_TRUE(isError(second.walk(RootFid, 3, "new")));
}

TEST_F(TestSession, fidOfFileRemovedByAnotherSession) {
	listen();
	auto first = connect();
	createInRoot(first, "notes");
	ASSERT_TRUE(is<styxe::Response::Walk>(first.walk(RootFid, 2, "notes")));

	auto second = connect();
	ASSERT_TRUE(is<styxe::Response::Walk>(second.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Remove>(second.call(styxe::Request::Remove{2})));

	// The link is gone: the first session's fid has no name to report or remove
	EXPECT_TRUE(isError(first.call(styxe::Request::Stat{2})));
	auto stat = dontTouch();
	stat.name = "other";
	EXPECT_TRUE(isError(first.call(wstat(2, stat))));
	EXPECT_TRUE(isError(first.call(styxe::Request::Remove{2})));
}

TEST_F(TestSession, statReportsOwnerAndGroupNames) {
	listen();
	auto client = connect("other");

	auto const stat = client.stat(RootFid);
	EXPECT_EQ(expectedUserName(Owner.uid), asString(stat.uid));
	EXPECT_EQ(expectedGroupName(Owner.gid), asString(stat.gid));
	EXPECT_EQ(expectedUserName(Owner.uid), asString(stat.muid));
}

TEST_F(TestSession, statOfIdsWithoutAccountIsNumeric) {
	if (accountName(Stranger.uid) || groupAccountName(Stranger.gid)) {
		GTEST_SKIP() << "the host has an account for the test's stranger ids";
	}

	listen();
	auto owner = connect();
	createInRoot(owner, "shared", DirBit | 0777);

	auto stranger = connect("stranger");
	ASSERT_TRUE(is<styxe::Response::Walk>(stranger.walk(RootFid, 2, "shared")));
	ASSERT_TRUE(is<styxe::Response::Create>(
					stranger.call(styxe::Request::Create{2, "mine", 0644, styxe::OpenMode::READ})));

	auto const stat = stranger.stat(2);
	EXPECT_EQ(std::string{"3999999"}, asString(stat.uid));
	EXPECT_EQ(std::string{"3999998"}, asString(stat.gid));
}


/// Write text into a file of the root, creating it.
void writeFile(Client& client, StringView name, StringView text) {
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 90)));
	ASSERT_TRUE(is<styxe::Response::Create>(client.call(styxe::Request::Create{90, name, 0644, styxe::OpenMode::RDWR})));
	ASSERT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{90, 0}, text.view()})));
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{90})));
}


TEST_F(TestSession, openWithTruncEmptiesFile) {
	listen();
	auto client = connect();
	writeFile(client, "notes", "hello");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	EXPECT_EQ(5U, client.stat(2).length);
	ASSERT_TRUE(is<styxe::Response::Open>(
					client.call(styxe::Request::Open{2, styxe::OpenMode::WRITE | styxe::OpenMode::TRUNC})));
	EXPECT_EQ(0U, client.stat(2).length);
}

TEST_F(TestSession, openWithTruncNeedsWritePermission) {
	listen();
	auto owner = connect();
	writeFile(owner, "notes", "hello");

	auto other = connect("other");
	ASSERT_TRUE(is<styxe::Response::Walk>(other.walk(RootFid, 2, "notes")));
	EXPECT_TRUE(isError(other.call(styxe::Request::Open{2, styxe::OpenMode::READ | styxe::OpenMode::TRUNC})));
	EXPECT_EQ(5U, other.stat(2).length);
}

TEST_F(TestSession, openFidTwiceFails) {
	listen();
	auto client = connect();
	writeFile(client, "notes", "hello");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));
}

TEST_F(TestSession, openWithRemoveOnCloseRemovesFileOnClunk) {
	listen();
	auto client = connect();
	writeFile(client, "notes", "hello");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Open>(
					client.call(styxe::Request::Open{2, styxe::OpenMode::READ | styxe::OpenMode::RCLOSE})));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "notes")));  // Still there while open

	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
	EXPECT_TRUE(isError(client.walk(RootFid, 4, "notes")));
}

TEST_F(TestSession, openWithRemoveOnCloseNeedsDirectoryWritePermission) {
	listen();
	auto owner = connect();
	createInRoot(owner, "notes", 0666);

	auto other = connect("other");
	ASSERT_TRUE(is<styxe::Response::Walk>(other.walk(RootFid, 2, "notes")));
	EXPECT_TRUE(isError(other.call(styxe::Request::Open{2, styxe::OpenMode::READ | styxe::OpenMode::RCLOSE})));
}

TEST_F(TestSession, wstatChangesLength) {
	listen();
	auto client = connect();
	writeFile(client, "notes", "hello");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	auto stat = dontTouch();
	stat.length = 2;
	stat.mode = 0600;
	ASSERT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, stat))));

	auto const changed = client.stat(2);
	EXPECT_EQ(2U, changed.length);
	EXPECT_EQ(0600U, changed.mode & 0777);

	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));
	auto read = client.call(styxe::Request::Read{2, 0, 64});
	ASSERT_TRUE(is<styxe::Response::Read>(read));
	EXPECT_EQ(StringView{"he"}, StringView{std::get<styxe::Response::Read>(read).data});
}

TEST_F(TestSession, wstatLengthNeedsWritePermission) {
	listen();
	auto owner = connect();
	writeFile(owner, "notes", "hello");

	auto other = connect("other");
	ASSERT_TRUE(is<styxe::Response::Walk>(other.walk(RootFid, 2, "notes")));
	auto stat = dontTouch();
	stat.length = 0;
	EXPECT_TRUE(isError(other.call(wstat(2, stat))));
	EXPECT_EQ(5U, other.stat(2).length);
}

TEST_F(TestSession, qidPathsAreUniqueAcrossDrivers) {
	listen();
	auto client = connect();
	createInRoot(client, "file-a");
	createInRoot(client, "dir-b", DirBit | 0755);
	createInRoot(client, "file-c");

	// The root and the directory are served by the directory driver, the files by RamFS: each driver numbers its
	// own nodes from zero, which used to make their qids collide.
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "file-a")));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "dir-b")));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 4, "file-c")));

	uint64 const paths[] = {
		client.stat(RootFid).qid.path, client.stat(2).qid.path, client.stat(3).qid.path, client.stat(4).qid.path
	};
	for (size_t i = 0; i < 4; ++i) {
		for (size_t j = i + 1; j < 4; ++j) {
			EXPECT_NE(paths[i], paths[j]) << "qid " << i << " and " << j;
		}
	}
}

TEST_F(TestSession, qidVersionChangesWithContent) {
	listen();
	auto client = connect();
	writeFile(client, "notes", "hello");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	auto const before = client.stat(2).qid.version;
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::WRITE})));
	ASSERT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 0}, StringView{"bye"}.view()})));
	EXPECT_NE(before, client.stat(2).qid.version);
}

TEST_F(TestSession, partialWalkReportsHowFarThePathExists) {
	listen();
	auto client = connect();
	createInRoot(client, "dir", DirBit | 0755);

	auto walked = client.walkPath(RootFid, 2, {"dir", "missing", "deeper"});
	ASSERT_TRUE(is<styxe::Response::Walk>(walked));
	EXPECT_EQ(1U, std::get<styxe::Response::Walk>(walked).qids.size());
	EXPECT_EQ(static_cast<byte>(styxe::QidType::DIR), std::get<styxe::Response::Walk>(walked).qids[0].type);

	// A partial walk does not create the new fid
	EXPECT_TRUE(isError(client.call(styxe::Request::Stat{2})));

	// When the first element does not exist, the walk is an error
	EXPECT_TRUE(isError(client.walkPath(RootFid, 2, {"missing", "dir"})));
}

TEST_F(TestSession, walkCanMoveTheFidItself) {
	listen();
	auto client = connect();
	createInRoot(client, "dir", DirBit | 0755);

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(2, 2, "dir")));
	EXPECT_EQ(StringView{"dir"}, client.stat(2).name);
}

TEST_F(TestSession, walkFromOpenFidFails) {
	listen();
	auto client = connect();
	createInRoot(client, "dir", DirBit | 0755);

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));
	EXPECT_TRUE(isError(client.walk(2, 3, "dir")));
	EXPECT_TRUE(isError(client.walk(2, 2)));
}

TEST_F(TestSession, openFidCanBeCopied) {
	listen();
	auto client = connect();
	createInRoot(client, "notes");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::RDWR})));
	ASSERT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 0}, wrapMemory("hello", 5)})));

	// As Linux does if a file has several names. The copy names the file, and is not open
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(2, 3)));
	EXPECT_TRUE(isError(client.call(styxe::Request::Read{3, 0, 5})));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{3, styxe::OpenMode::READ})));
	EXPECT_EQ("hello", readAll(client, 3));
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
	EXPECT_EQ("hello", readAll(client, 3));
}

TEST_F(TestSession, attachSelectsTreeByPath) {
	listen();
	auto owner = connect();
	createInRoot(owner, "tree", DirBit | 0755);
	ASSERT_TRUE(is<styxe::Response::Walk>(owner.walk(RootFid, 2, "tree")));
	ASSERT_TRUE(is<styxe::Response::Create>(owner.call(styxe::Request::Create{2, "inside", 0644, styxe::OpenMode::READ})));

	auto client = Client{_iocontext, _socketPath};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner", "/tree/")));
	EXPECT_EQ(StringView{"/"}, client.stat(RootFid).name);  // The tree is the root of the session
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "inside")));
}

TEST_F(TestSession, attachToMissingTreeOrFileFails) {
	listen();
	auto owner = connect();
	createInRoot(owner, "file");

	auto missing = Client{_iocontext, _socketPath};
	EXPECT_TRUE(isError(missing.attach("owner", "missing")));

	auto file = Client{_iocontext, _socketPath};
	EXPECT_TRUE(isError(file.attach("owner", "file")));
}


//----------------------------------------------------------------------------------------------------------------------
// Walking '..'
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, walkDotDotReturnsToParent) {
	listen();
	auto client = connect();
	createInRoot(client, "dir", DirBit | 0755);
	createInRoot(client, "file");

	auto walked = client.walkPath(RootFid, 2, {"dir", "..", "file"});
	ASSERT_TRUE(is<styxe::Response::Walk>(walked));
	EXPECT_EQ(3U, std::get<styxe::Response::Walk>(walked).qids.size());
	EXPECT_EQ(StringView{"file"}, client.stat(2).name);

	// The parent of the root is the root
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walkPath(RootFid, 3, {"..", ".."})));
	EXPECT_EQ(StringView{"/"}, client.stat(3).name);
	EXPECT_EQ(client.stat(RootFid).qid.path, client.stat(3).qid.path);
}

TEST_F(TestSession, walkDotDotDoesNotLeaveAttachedTree) {
	listen();
	auto owner = connect();
	createInRoot(owner, "tree", DirBit | 0755);
	createInRoot(owner, "outside");

	auto client = Client{_iocontext, _socketPath};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner", "tree")));
	auto const treePath = client.stat(RootFid).qid.path;

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "..")));
	EXPECT_EQ(treePath, client.stat(2).qid.path);
	EXPECT_EQ(StringView{"/"}, client.stat(2).name);

	// '..' stays in the tree, where 'outside' does not exist: a partial walk
	auto walked = client.walkPath(RootFid, 3, {"..", "outside"});
	ASSERT_TRUE(is<styxe::Response::Walk>(walked));
	EXPECT_EQ(1U, std::get<styxe::Response::Walk>(walked).qids.size());
	EXPECT_TRUE(isError(client.call(styxe::Request::Stat{3})));
}

TEST_F(TestSession, walkedDotDotFidCanBeRenamed) {
	listen();
	auto client = connect();
	createInRoot(client, "dir", DirBit | 0755);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "dir")));
	ASSERT_TRUE(is<styxe::Response::Create>(
					client.call(styxe::Request::Create{2, "sub", DirBit | 0755, styxe::OpenMode::READ})));

	// Fid 3 reaches 'dir' through '..': it still knows the directory 'dir' is linked from
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walkPath(RootFid, 3, {"dir", "sub", ".."})));
	EXPECT_EQ(StringView{"dir"}, client.stat(3).name);
	auto stat = dontTouch();
	stat.name = "renamed";
	EXPECT_TRUE(is<styxe::Response::WStat>(client.call(wstat(3, stat))));
}


//----------------------------------------------------------------------------------------------------------------------
// Version negotiation
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, negotiatesExtensions) {
	listen();

	for (auto const version : {styxe::_9P2000U::kProtocolVersion, styxe::_9P2000E::kProtocolVersion,
							   styxe::_9P2000L::kProtocolVersion, styxe::kProtocolVersion}) {
		auto client = Client{_iocontext, _socketPath};
		auto response = client.negotiate(version);
		ASSERT_TRUE(is<styxe::Response::Version>(response));
		EXPECT_EQ(version, std::get<styxe::Response::Version>(response).version);
	}

	// An unknown extension falls back to the base protocol; anything else is unknown
	auto unknownExtension = Client{_iocontext, _socketPath};
	auto fallback = unknownExtension.negotiate("9P2000.xyz");
	ASSERT_TRUE(is<styxe::Response::Version>(fallback));
	EXPECT_EQ(styxe::kProtocolVersion, std::get<styxe::Response::Version>(fallback).version);

	auto unknown = Client{_iocontext, _socketPath};
	auto refused = unknown.negotiate("NotNine");
	ASSERT_TRUE(is<styxe::Response::Version>(refused));
	EXPECT_EQ(styxe::kUnknownProtocolVersion, std::get<styxe::Response::Version>(refused).version);
}

TEST_F(TestSession, announcesPromisesThatAreAskedFor) {
	listen();

	struct Example {
		StringView proposed;
		StringView answer;
	};
	for (auto const& [proposed, answer] : {Example{"9P2000.L+ordered", "9P2000.L+ordered"},
										   Example{"9P2000.L+later+ordered+ordered", "9P2000.L+ordered"},
										   Example{"9P2000.L+changes", "9P2000.L+changes"},
										   Example{"9P2000.L+changes+ordered", "9P2000.L+ordered+changes"},
										   Example{"9P2000.L+creations", "9P2000.L+creations"},
										   Example{"9P2000.L+creations+changes+ordered",
												   "9P2000.L+ordered+changes+creations"},
										   Example{"9P2000.L+creations+ordered", "9P2000.L+ordered+creations"},
										   Example{"9P2000.L+creations+changes", "9P2000.L+changes+creations"},
										   Example{"9P2000.L+later", "9P2000.L"},
										   Example{"9P2000.L+", "9P2000.L"},
										   Example{"9P2000.L+orderedx", "9P2000.L"},
										   Example{"9P2000.L", "9P2000.L"},
										   Example{"9P2000.Lordered", "9P2000"},
										   Example{"9P2000.u+ordered", "9P2000"}}) {
		auto client = Client{_iocontext, _socketPath};
		auto const response = client.negotiate(proposed);
		ASSERT_TRUE(is<styxe::Response::Version>(response));
		EXPECT_EQ(answer, std::get<styxe::Response::Version>(response).version);
	}
}

TEST_F(TestSession, promisesDoNotChangeTheDialect) {
	listen();
	auto client = connect("owner", "9P2000.L+ordered");
	EXPECT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(
			client.call(styxe::_9P2000L::Request::GetAttr{RootFid, styxe::_9P2000L::AttributesMask::GET_ALL})));
}


//----------------------------------------------------------------------------------------------------------------------
// 9P2000.u
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, unixStatHasNumericIds) {
	listen();
	auto client = connect("owner", styxe::_9P2000U::kProtocolVersion);

	auto response = client.call(styxe::Request::Stat{RootFid});
	ASSERT_TRUE(is<styxe::_9P2000U::Response::Stat>(response));
	auto const& stat = std::get<styxe::_9P2000U::Response::Stat>(response).data;
	EXPECT_EQ(Owner.uid, stat.n_uid);
	EXPECT_EQ(Owner.gid, stat.n_gid);
	EXPECT_EQ(StringView{"/"}, stat.name);
}

TEST_F(TestSession, unixErrorsCarryErrno) {
	listen();
	auto client = connect("owner", styxe::_9P2000U::kProtocolVersion);

	auto response = client.walk(RootFid, 2, "missing");
	ASSERT_TRUE(is<styxe::_9P2000U::Response::Error>(response));
	EXPECT_EQ(static_cast<uint32>(GenericError::NOENT), std::get<styxe::_9P2000U::Response::Error>(response).errcode);
}

TEST_F(TestSession, unixCreateAndWStat) {
	listen();
	auto client = connect("owner", styxe::_9P2000U::kProtocolVersion);

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	auto const symlink = static_cast<uint32>(styxe::DirMode::SYMLINK);
	EXPECT_TRUE(is<styxe::_9P2000U::Response::Error>(client.call(
					styxe::_9P2000U::Request::Create{{2, "link", symlink | 0777, styxe::OpenMode::READ}, "target"})));
	ASSERT_TRUE(is<styxe::Response::Create>(client.call(
					styxe::_9P2000U::Request::Create{{2, "notes", 0644, styxe::OpenMode::READ}, ""})));
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "notes")));

	styxe::_9P2000U::StatEx stat;
	static_cast<styxe::Stat&>(stat) = dontTouch();
	stat.n_uid = ~0U;
	stat.n_gid = ~0U;
	stat.n_muid = ~0U;
	stat.mode = 0600;
	stat.size = styxe::DirListingWriter::sizeStat(stat);
	EXPECT_TRUE(is<styxe::Response::WStat>(client.call(styxe::_9P2000U::Request::WStat{3, stat})));

	stat.mode = ~0U;
	stat.n_uid = 42;
	EXPECT_TRUE(is<styxe::_9P2000U::Response::Error>(client.call(styxe::_9P2000U::Request::WStat{3, stat})));
}


//----------------------------------------------------------------------------------------------------------------------
// 9P2000.e
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, erlangShortWriteAndRead) {
	listen();
	auto client = connect("owner", styxe::_9P2000E::kProtocolVersion);
	createInRoot(client, "notes");

	byte pathBuffer[64];
	auto pathWriter = ByteWriter{wrapMemory(pathBuffer)};
	auto encoder = styxe::Encoder{pathWriter};
	encoder << StringView{"notes"};
	auto const path = styxe::WalkPath{1, pathWriter.viewWritten()};

	auto written = client.call(styxe::_9P2000E::Request::ShortWrite{{RootFid}, path, StringView{"hello"}.view()});
	ASSERT_TRUE(is<styxe::_9P2000E::Response::ShortWrite>(written));
	EXPECT_EQ(5U, std::get<styxe::_9P2000E::Response::ShortWrite>(written).count);

	auto read = client.call(styxe::_9P2000E::Request::ShortRead{{RootFid}, path});
	ASSERT_TRUE(is<styxe::_9P2000E::Response::ShortRead>(read));
	EXPECT_EQ(StringView{"hello"}, StringView{std::get<styxe::_9P2000E::Response::ShortRead>(read).data});

	// A short write replaces the content
	ASSERT_TRUE(is<styxe::_9P2000E::Response::ShortWrite>(
					client.call(styxe::_9P2000E::Request::ShortWrite{{RootFid}, path, StringView{"hi"}.view()})));
	read = client.call(styxe::_9P2000E::Request::ShortRead{{RootFid}, path});
	ASSERT_TRUE(is<styxe::_9P2000E::Response::ShortRead>(read));
	EXPECT_EQ(StringView{"hi"}, StringView{std::get<styxe::_9P2000E::Response::ShortRead>(read).data});
}

TEST_F(TestSession, erlangSessionKeysAreUnknown) {
	listen();
	auto client = Client{_iocontext, _socketPath, styxe::_9P2000E::kProtocolVersion};
	ASSERT_TRUE(is<styxe::Response::Version>(client.negotiate(styxe::_9P2000E::kProtocolVersion)));

	styxe::_9P2000E::Request::Session session{};
	EXPECT_TRUE(isError(client.call(session)));
}


//----------------------------------------------------------------------------------------------------------------------
// 9P2000.L
//----------------------------------------------------------------------------------------------------------------------

namespace {

constexpr uint32 LinuxReadWrite = 02;
constexpr uint32 LinuxRemoveDir = 0x200;

uint32 lerror(styxe::ResponseMessage const& response) {
	auto const error = std::get_if<styxe::_9P2000L::Response::LError>(&response);
	return error ? error->ecode : 0;
}

}  // anonymous namespace


/// A client can not know that a walk ended early, so it can go on with a fid that does not exist
TEST_F(TestSession, unknownFidsAreNotAnIoError) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);

	constexpr auto BadFid = static_cast<uint32>(GenericError::BADF);
	EXPECT_EQ(BadFid, lerror(client.walk(99, 100, "file")));
	EXPECT_EQ(BadFid, lerror(client.call(styxe::Request::Clunk{99})));
	EXPECT_EQ(BadFid, lerror(client.call(styxe::Request::Read{99, 0, 16})));
	EXPECT_EQ(BadFid, lerror(client.call(styxe::Request::Write{99, 0, StringView{"text"}.view()})));
}

TEST_F(TestSession, linuxFileLifecycle) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);

	// Create, write and read a file
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	auto created = client.call(styxe::_9P2000L::Request::LCreate{2, "notes", LinuxReadWrite, 0644, 0});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(created));
	ASSERT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 0}, StringView{"hello"}.view()})));

	auto attr = client.call(styxe::_9P2000L::Request::GetAttr{2, styxe::_9P2000L::AttributesMask::GET_ALL});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(attr));
	auto const& attributes = std::get<styxe::_9P2000L::Response::GetAttr>(attr);
	EXPECT_EQ(5U, attributes.size);
	EXPECT_EQ(0100644U, attributes.mode);
	EXPECT_EQ(Owner.uid, attributes.uid);
	EXPECT_EQ(1U, attributes.nlink);

	// Change size and mode
	styxe::_9P2000L::Request::SetAttr setattr{};
	setattr.fid = 2;
	setattr.valid = styxe::_9P2000L::SetAttributesMaks::SET_SIZE | styxe::_9P2000L::SetAttributesMaks::SET_MODE;
	setattr.size = 2;
	setattr.mode = 0600;
	ASSERT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(client.call(setattr)));
	attr = client.call(styxe::_9P2000L::Request::GetAttr{2, styxe::_9P2000L::AttributesMask::GET_ALL});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(attr));
	EXPECT_EQ(2U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).size);
	EXPECT_EQ(0100600U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).mode);
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));

	// Rename, then unlink
	EXPECT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(
					client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "notes", RootFid, "renamed"})));
	EXPECT_EQ(static_cast<uint32>(GenericError::NOENT), lerror(client.walk(RootFid, 3, "notes")));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::UnlinkAt>(
					client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, "renamed", 0})));
	EXPECT_EQ(static_cast<uint32>(GenericError::NOENT), lerror(client.walk(RootFid, 3, "renamed")));
}

// Clients can save round trips by sending requests that depend on each other without waiting. They choose the fids, so
// they can name in advance what a walk is going to find.
TEST_F(TestSession, requestsSentTogetherTakeEffectInOrder) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	createInVfs("dir");

	client.postWalk(RootFid, 2, {"dir"});
	client.post(styxe::_9P2000L::Request::LCreate{2, "notes", LinuxReadWrite, 0644, 0});
	client.post(styxe::Request::Write{{2, 0}, StringView{"hello"}.view()});
	client.post(styxe::Request::Clunk{2});
	client.post(styxe::_9P2000L::Request::RenameAt{RootFid, "dir", RootFid, "renamed"});
	client.postWalk(RootFid, 2, {"renamed", "notes"});  // The same fid again
	client.post(styxe::_9P2000L::Request::GetAttr{2, styxe::_9P2000L::AttributesMask::GET_ALL});
	client.post(styxe::_9P2000L::Request::LOpen{2, 0});
	client.post(styxe::Request::Read{2, 0, 64});
	auto const last = client.post(styxe::Request::Clunk{2});

	EXPECT_TRUE(is<styxe::Response::Walk>(client.receive()));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::LCreate>(client.receive()));
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.receive()));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(client.receive()));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.receive()));
	auto const attributes = client.receive();
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(attributes));
	EXPECT_EQ(5U, std::get<styxe::_9P2000L::Response::GetAttr>(attributes).size);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.receive()));
	auto const read = client.receive();
	ASSERT_TRUE(is<styxe::Response::Read>(read));
	EXPECT_EQ(StringView{"hello"}.view(), std::get<styxe::Response::Read>(read).data);
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.receive()));
	EXPECT_EQ(last, client.receivedTag());
}

TEST_F(TestSession, requestsThatFollowAFailedWalkAreErrors) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	createInVfs("dir");

	auto const sendTheRest = [&client]() {
		client.post(styxe::_9P2000L::Request::GetAttr{2, styxe::_9P2000L::AttributesMask::GET_ALL});
		client.post(styxe::_9P2000L::Request::LOpen{2, 0});
		client.post(styxe::Request::Read{2, 0, 64});
		client.post(styxe::Request::Clunk{2});
	};

	client.postWalk(RootFid, 2, {"missing"});
	sendTheRest();
	EXPECT_EQ(static_cast<uint32>(GenericError::NOENT), lerror(client.receive()));
	for (int i = 0; i < 4; ++i) {
		EXPECT_NE(0U, lerror(client.receive())) << i;
	}

	// This walk finds only the first name, which is not an error in 9P, but gives no fid either
	client.postWalk(RootFid, 2, {"dir", "missing"});
	sendTheRest();
	EXPECT_TRUE(is<styxe::Response::Walk>(client.receive()));
	for (int i = 0; i < 4; ++i) {
		EXPECT_NE(0U, lerror(client.receive())) << i;
	}

	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "dir")));
}

TEST_F(TestSession, moreRequestsCanBeSentTogetherThanAreWorkedOn) {
	_config.maxRequests = 2;
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	createInVfs("dir");

	constexpr int Count = 30;  // Few enough for the socket: the server only works once this waits for a response
	for (styxe::Fid fid = 10; fid < 10 + Count; ++fid) {
		client.postWalk(RootFid, fid, {"dir"});
		client.post(styxe::_9P2000L::Request::GetAttr{fid, styxe::_9P2000L::AttributesMask::GET_ALL});
		client.post(styxe::Request::Clunk{fid});
	}
	for (int i = 0; i < Count; ++i) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.receive())) << i;
		ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(client.receive())) << i;
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.receive())) << i;
	}
}

TEST_F(TestSession, linuxDirectories) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);

	auto made = client.call(styxe::_9P2000L::Request::MkDir{RootFid, "dir", 0755, 0});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::MkDir>(made));
	EXPECT_EQ(static_cast<byte>(styxe::QidType::DIR), std::get<styxe::_9P2000L::Response::MkDir>(made).qid.type);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
					client.call(styxe::_9P2000L::Request::LCreate{2, "file", LinuxReadWrite, 0644, 0})));
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));

	// List the root
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{3, 0})));
	auto listing = client.call(styxe::_9P2000L::Request::ReadDir{3, 0, 4096});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::ReadDir>(listing));
	auto reader = styxe::_9P2000L::DirEntryReader{std::get<styxe::_9P2000L::Response::ReadDir>(listing).data};
	std::string names;
	uint64 lastOffset = 0;
	for (auto const& entry : reader) {
		names += asString(entry.name) + ";";
		lastOffset = entry.offset;
	}
	EXPECT_NE(std::string::npos, names.find("dir;"));
	EXPECT_NE(std::string::npos, names.find("file;"));

	// Reading from the last offset returns nothing more
	auto rest = client.call(styxe::_9P2000L::Request::ReadDir{3, lastOffset, 4096});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::ReadDir>(rest));
	EXPECT_EQ(0U, std::get<styxe::_9P2000L::Response::ReadDir>(rest).data.size());

	// unlinkat checks the kind of the file
	EXPECT_EQ(static_cast<uint32>(GenericError::ISDIR),
			  lerror(client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, "dir", 0})));
	EXPECT_EQ(static_cast<uint32>(GenericError::NOTDIR),
			  lerror(client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, "file", LinuxRemoveDir})));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::UnlinkAt>(
					client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, "dir", LinuxRemoveDir})));
}

TEST_F(TestSession, linuxRenameReplacesFileAndLinks) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	for (auto const name : {"a", "b"}) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
		ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
						client.call(styxe::_9P2000L::Request::LCreate{2, name, LinuxReadWrite, 0644, 0})));
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
	}

	// rename(2) replaces a file that has the new name
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "a")));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::Rename>(client.call(styxe::_9P2000L::Request::Rename{3, RootFid, "b"})));
	EXPECT_TRUE(isError(client.walk(RootFid, 4, "a")) || lerror(client.walk(RootFid, 4, "a")) != 0);

	// A hard link names the same file
	EXPECT_TRUE(is<styxe::_9P2000L::Response::Link>(client.call(styxe::_9P2000L::Request::Link{RootFid, 3, "c"})));
	auto attr = client.call(styxe::_9P2000L::Request::GetAttr{3, styxe::_9P2000L::AttributesMask::GET_ALL});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(attr));
	EXPECT_EQ(2U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).nlink);

	// Moving between directories is EXDEV: clients copy instead
	auto made = client.call(styxe::_9P2000L::Request::MkDir{RootFid, "dir", 0755, 0});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::MkDir>(made));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 5, "dir")));
	EXPECT_EQ(static_cast<uint32>(GenericError::XDEV),
			  lerror(client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "c", 5, "c"})));
}

TEST_F(TestSession, linuxUnsupportedOperationsAndStatfs) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);

	EXPECT_EQ(95U, lerror(client.call(styxe::_9P2000L::Request::Symlink{RootFid, "link", "target", 0})));
	EXPECT_EQ(95U, lerror(client.call(styxe::_9P2000L::Request::XAttrWalk{RootFid, 2, "user.x"})));

	auto stats = client.call(styxe::_9P2000L::Request::StatFS{RootFid});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::StatFS>(stats));
	EXPECT_EQ(0x01021997U, std::get<styxe::_9P2000L::Response::StatFS>(stats).type);

}


//----------------------------------------------------------------------------------------------------------------------
// Ill-formed requests: the connection is closed, without a response
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, messageOfAnotherDialectClosesConnection) {
	listen();

	// 9P2000.L has no Tcreate: in a .L session it is ill-formed
	auto linuxClient = connect("owner", styxe::_9P2000L::kProtocolVersion);
	ASSERT_TRUE(is<styxe::Response::Walk>(linuxClient.walk(RootFid, 2)));
	EXPECT_TRUE(linuxClient.isClosedBy(styxe::Request::Create{2, "notes", 0644, styxe::OpenMode::READ}));

	// And 9P2000 has no Tgetattr
	auto base = connect();
	EXPECT_TRUE(base.isClosedBy(styxe::_9P2000L::Request::GetAttr{RootFid, styxe::_9P2000L::AttributesMask::GET_ALL}));

	// Other clients are still served
	auto client = connect();
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
}

TEST_F(TestSession, requestBeforeAttachClosesConnection) {
	listen();

	auto client = Client{_iocontext, _socketPath};
	ASSERT_TRUE(is<styxe::Response::Version>(client.negotiate(styxe::kProtocolVersion)));
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Clunk{RootFid}));
}

TEST_F(TestSession, wellFormedErrorsAreAnswered) {
	// For contrast: a well-formed request that fails is answered, and the session goes on
	listen();
	auto client = connect();

	EXPECT_TRUE(isError(client.walk(RootFid, 2, "missing")));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
}


//----------------------------------------------------------------------------------------------------------------------
// One response per request. The client checks the tag and size of every response.
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, failedReadIsAnsweredOnce) {
	createBroken("broken", BrokenFs::FailingRead);
	listen();

	for (auto const version : {styxe::kProtocolVersion, styxe::_9P2000U::kProtocolVersion,
							   styxe::_9P2000E::kProtocolVersion, styxe::_9P2000L::kProtocolVersion}) {
		auto client = connect("owner", version);
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "broken")));
		if (version == styxe::_9P2000L::kProtocolVersion) {
			ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, 0})));
		} else {
			ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));
		}

		auto const failed = client.call(styxe::Request::Read{2, 0, 64});
		EXPECT_FALSE(is<styxe::Response::Read>(failed));
		if (version == styxe::_9P2000L::kProtocolVersion) {
			EXPECT_EQ(static_cast<uint32>(GenericError::NOSPC), lerror(failed));
		}

		// What follows is the response to the next request
		EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
		EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	}
}

TEST_F(TestSession, readOfFileOpenForWritingIsAnsweredOnce) {
	listen();
	auto client = connect();
	writeFile(client, "notes", "hello");

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::WRITE})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Read{2, 0, 64})));
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
}

TEST_F(TestSession, failedRequestsKeepTheSession) {
	listen();
	auto client = connect();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));

	// These used to drop the fids of a session that was attached already
	EXPECT_TRUE(isError(client.call(styxe::Request::Attach{3, styxe::kNoFID, "nobody", ""})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Auth{4, "owner", ""})));
	EXPECT_TRUE(is<styxe::Response::Stat>(client.call(styxe::Request::Stat{2})));
}

TEST_F(TestSession, runningOutOfMemoryEndsOnlyTheSession) {
	createBroken("broken", BrokenFs::ThrowingRead);
	listen();
	auto client = connect();
	createInRoot(client, "file");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "broken")));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Read{2, 0, 64}));

	auto second = connect();
	EXPECT_TRUE(is<styxe::Response::Walk>(second.walk(RootFid, 2, "file")));
}

TEST_F(TestSession, fullStorageIsAnError) {
	listen();
	auto client = connect();
	writeFile(client, "file", "hello");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "file")));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::RDWR})));

	auto stat = dontTouch();
	for (auto const length : {uint64{RamFsCapacity} + 1, ~uint64{0} - 1}) {  // The last is one no buffer can have
		stat.length = length;
		EXPECT_TRUE(isError(client.call(wstat(2, stat))));
	}
	auto const text = StringView{"x"};
	for (auto const offset : {uint64{RamFsCapacity}, ~uint64{0}}) {
		EXPECT_TRUE(isError(client.call(styxe::Request::Write{{2, offset}, text.view()})));
	}

	// The file is as it was, and the session goes on
	EXPECT_EQ(5U, client.stat(2).length);
	stat.length = RamFsCapacity;
	EXPECT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, stat))));
	EXPECT_EQ(RamFsCapacity, client.stat(2).length);
}

TEST_F(TestSession, readPastTheEndReturnsNothing) {
	listen();
	auto client = connect();
	writeFile(client, "file", "hello");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "file")));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));

	for (auto const offset : {uint64{5}, uint64{6}, ~uint64{0}}) {
		auto const read = client.call(styxe::Request::Read{2, offset, 64});
		ASSERT_TRUE(is<styxe::Response::Read>(read)) << offset;
		EXPECT_EQ(0U, std::get<styxe::Response::Read>(read).data.size());
	}
}

TEST_F(TestSession, recreatedFileHasNewQid) {
	listen();
	auto client = connect();
	writeFile(client, "file", "old");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "file")));
	auto const oldQid = client.stat(2).qid;
	ASSERT_TRUE(is<styxe::Response::Remove>(client.call(styxe::Request::Remove{2})));

	// The VFS uses the place of the old file for the new one, which must not be taken for it
	writeFile(client, "file", "new");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "file")));
	EXPECT_NE(oldQid.path, client.stat(2).qid.path);
}


//----------------------------------------------------------------------------------------------------------------------
// Message size
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, readsFitNegotiatedMessageSize) {
	listen();
	auto writer = connect();
	auto const content = std::string(5000, 'x');
	writeFile(writer, "big", StringView{content.data(), 5000});

	for (styxe::size_type const messageSize : {256U, 257U, 4200U, MaxMessageSize}) {
		auto client = Client{_iocontext, _socketPath};
		ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner", {}, messageSize)));
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "big")));
		ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));

		// After the header and the count of the data
		auto const room = messageSize - 11;
		auto read = client.call(styxe::Request::Read{2, 0, ~0U});
		ASSERT_TRUE(is<styxe::Response::Read>(read));
		EXPECT_EQ(std::min(room, 5000U), std::get<styxe::Response::Read>(read).data.size());

		read = client.call(styxe::Request::Read{2, 0, 100});
		ASSERT_TRUE(is<styxe::Response::Read>(read));
		EXPECT_EQ(100U, std::get<styxe::Response::Read>(read).data.size());

		// Everything else fits too
		EXPECT_TRUE(is<styxe::Response::Read>(client.call(styxe::Request::Read{RootFid, 0, ~0U})));
		EXPECT_TRUE(is<styxe::Response::Stat>(client.call(styxe::Request::Stat{2})));
	}
}

TEST_F(TestSession, shortReadsAndListingsFitNegotiatedMessageSize) {
	listen();
	auto writer = connect();
	auto const content = std::string(500, 'x');
	writeFile(writer, "fits", StringView{content.data(), 500 - 11});
	writeFile(writer, "big", StringView{content.data(), 500 - 10});

	auto const shortRead = [this](StringView name) {
		auto client = Client{_iocontext, _socketPath, styxe::_9P2000E::kProtocolVersion};
		EXPECT_TRUE(is<styxe::Response::Attach>(client.attach("owner", {}, 500)));
		byte pathBuffer[64];
		auto pathWriter = ByteWriter{wrapMemory(pathBuffer)};
		auto encoder = styxe::Encoder{pathWriter};
		encoder << name;
		return is<styxe::_9P2000E::Response::ShortRead>(client.call(
				styxe::_9P2000E::Request::ShortRead{{RootFid}, styxe::WalkPath{1, pathWriter.viewWritten()}}));
	};
	EXPECT_TRUE(shortRead("fits"));
	EXPECT_FALSE(shortRead("big"));

	for (int i = 0; i < 30; ++i) {
		createInRoot(writer, StringView{("file-" + std::to_string(i)).c_str()});
	}
	auto client = Client{_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner", {}, 300)));
	size_t count = 0;
	uint64 offset = 0;
	for (;;) {
		auto listing = client.call(styxe::_9P2000L::Request::ReadDir{RootFid, offset, 8192});
		ASSERT_TRUE(is<styxe::_9P2000L::Response::ReadDir>(listing));
		auto const data = std::get<styxe::_9P2000L::Response::ReadDir>(listing).data;
		if (data.empty()) {
			break;
		}
		for (auto const& entry : styxe::_9P2000L::DirEntryReader{data}) {
			count += 1;
			offset = entry.offset;
		}
	}
	EXPECT_EQ(32U, count);
}

TEST_F(TestSession, listingIntoTooSmallCountIsNotTheEndOfTheDirectory) {
	listen();
	auto client = connect();
	createInRoot(client, "file");
	EXPECT_TRUE(isError(client.call(styxe::Request::Read{RootFid, 0, 10})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Read{RootFid, 3, 4096})));  // Not where an entry starts

	auto linuxClient = connect("owner", styxe::_9P2000L::kProtocolVersion);
	EXPECT_EQ(static_cast<uint32>(GenericError::INVAL),
			  lerror(linuxClient.call(styxe::_9P2000L::Request::ReadDir{RootFid, 0, 10})));
}

TEST_F(TestSession, tooSmallMessageSizeIsRefused) {
	listen();

	auto client = Client{_iocontext, _socketPath};
	auto const refused = client.negotiate(styxe::kProtocolVersion, 255);
	ASSERT_TRUE(is<styxe::Response::Version>(refused));
	EXPECT_EQ(styxe::kUnknownProtocolVersion, std::get<styxe::Response::Version>(refused).version);

	// The client may propose another size
	EXPECT_TRUE(is<styxe::Response::Attach>(client.attach("owner")));

	// Not even a refusal fits
	auto tiny = Client{_iocontext, _socketPath};
	EXPECT_TRUE(tiny.isClosedBy(styxe::Request::Version{10, styxe::kProtocolVersion}));
}

TEST_F(TestSession, tooLargeRequestClosesConnection) {
	listen();
	auto const sendHeader = [](Client& client, uint32 messageSize) {
		byte buffer[7];
		auto writer = ByteWriter{wrapMemory(buffer)};
		auto encoder = styxe::Encoder{writer};
		encoder << styxe::MessageHeader{messageSize, 116, 1};  // Tread
		client.send(writer.viewWritten());
	};

	// Closed because of the header alone: the rest is never sent
	auto unversioned = Client{_iocontext, _socketPath};
	sendHeader(unversioned, MaxMessageSize + 1);
	EXPECT_TRUE(unversioned.isClosed());

	auto client = Client{_iocontext, _socketPath};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner", {}, 1024)));
	sendHeader(client, 1025);
	EXPECT_TRUE(client.isClosed());
}

TEST_F(TestSession, newVersionStartsNewSession) {
	listen();
	auto client = connect();
	writeFile(client, "temporary", "hello");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "temporary")));
	ASSERT_TRUE(is<styxe::Response::Open>(
					client.call(styxe::Request::Open{2, styxe::OpenMode::READ | styxe::OpenMode::RCLOSE})));

	// All fids are clunked, and a larger message size may be negotiated after a small one
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner", {}, 512)));
	EXPECT_FALSE(exists("temporary"));
	EXPECT_TRUE(isError(client.call(styxe::Request::Stat{2})));

	auto const again = client.negotiate(styxe::kProtocolVersion, 4096);
	ASSERT_TRUE(is<styxe::Response::Version>(again));
	EXPECT_EQ(4096U, std::get<styxe::Response::Version>(again).msize);
}


//----------------------------------------------------------------------------------------------------------------------
// Files with several links, and files without any
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, renamingLinkOntoLinkToSameFileKeepsBoth) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	auto base = connect();
	createInRoot(base, "a");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "a")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::Link>(client.call(styxe::_9P2000L::Request::Link{RootFid, 2, "b"})));

	EXPECT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(
					client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "a", RootFid, "b"})));
	EXPECT_TRUE(exists("a"));
	EXPECT_TRUE(exists("b"));
}

TEST_F(TestSession, failedRenameKeepsTheTarget) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	auto base = connect();
	createInRoot(base, "file");
	createInRoot(base, "dir", DirBit | 0755);

	EXPECT_EQ(static_cast<uint32>(GenericError::ISDIR),
			  lerror(client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "file", RootFid, "dir"})));
	EXPECT_EQ(static_cast<uint32>(GenericError::NOTDIR),
			  lerror(client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "dir", RootFid, "file"})));
	EXPECT_EQ(static_cast<uint32>(GenericError::NOENT),
			  lerror(client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "missing", RootFid, "file"})));
	EXPECT_TRUE(exists("file"));
	EXPECT_TRUE(exists("dir"));
}

TEST_F(TestSession, fidNamesTheLinkItFollowed) {
	listen();
	auto client = connect();
	createInRoot(client, "a");
	auto const nodeId = (*_vfs.lookup(_vfs.rootId(), "a")).nodeId;
	for (auto const name : {"b", "c", "d", "e"}) {
		ASSERT_TRUE(_vfs.link(Owner, name, _vfs.rootId(), nodeId).isOk());
	}

	styxe::Fid fid = 10;
	for (auto const name : {"a", "b", "c", "d", "e"}) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, fid, name)));
		EXPECT_EQ(StringView{name}, client.stat(fid).name);
		fid += 1;
	}

	// Rename c, remove b, and remove d on close
	auto stat = dontTouch();
	stat.name = "renamed";
	ASSERT_TRUE(is<styxe::Response::WStat>(client.call(wstat(12, stat))));
	EXPECT_EQ(StringView{"renamed"}, client.stat(12).name);
	ASSERT_TRUE(is<styxe::Response::Remove>(client.call(styxe::Request::Remove{11})));
	ASSERT_TRUE(is<styxe::Response::Open>(
					client.call(styxe::Request::Open{13, styxe::OpenMode::READ | styxe::OpenMode::RCLOSE})));
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{13})));

	EXPECT_TRUE(exists("a"));
	EXPECT_FALSE(exists("b"));
	EXPECT_FALSE(exists("c"));
	EXPECT_TRUE(exists("renamed"));
	EXPECT_FALSE(exists("d"));
	EXPECT_TRUE(exists("e"));
}

TEST_F(TestSession, openFileOutlivesItsLastLink) {
	listen();
	auto first = connect();
	writeFile(first, "notes", "hello");
	ASSERT_TRUE(is<styxe::Response::Walk>(first.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Open>(first.call(styxe::Request::Open{2, styxe::OpenMode::RDWR})));

	auto second = connect();
	ASSERT_TRUE(is<styxe::Response::Walk>(second.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Remove>(second.call(styxe::Request::Remove{2})));
	ASSERT_FALSE(exists("notes"));

	auto read = first.call(styxe::Request::Read{2, 0, 64});
	ASSERT_TRUE(is<styxe::Response::Read>(read));
	EXPECT_EQ(StringView{"hello"}, StringView{std::get<styxe::Response::Read>(read).data});
	EXPECT_TRUE(is<styxe::Response::Write>(first.call(styxe::Request::Write{{2, 5}, StringView{"!"}.view()})));
	EXPECT_EQ(6U, first.stat(2).length);
	EXPECT_TRUE(first.stat(2).name.empty());

	EXPECT_TRUE(is<styxe::Response::Clunk>(first.call(styxe::Request::Clunk{2})));
	EXPECT_TRUE(isError(first.call(styxe::Request::Read{2, 0, 64})));
}

TEST_F(TestSession, linuxOpenFileOutlivesItsLastLink) {
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
					client.call(styxe::_9P2000L::Request::LCreate{2, "notes", LinuxReadWrite, 0644, 0})));
	ASSERT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 0}, StringView{"hello"}.view()})));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::UnlinkAt>(
					client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, "notes", 0})));

	styxe::_9P2000L::Request::SetAttr setattr{};
	setattr.fid = 2;
	setattr.valid = styxe::_9P2000L::SetAttributesMaks::SET_SIZE | styxe::_9P2000L::SetAttributesMaks::SET_MODE;
	setattr.size = 2;
	setattr.mode = 0600;
	EXPECT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(client.call(setattr)));

	auto const attr = client.call(styxe::_9P2000L::Request::GetAttr{2, styxe::_9P2000L::AttributesMask::GET_ALL});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(attr));
	EXPECT_EQ(0U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).nlink);
	EXPECT_EQ(2U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).size);
	EXPECT_EQ(0100600U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).mode);

	// It can not be put back into the tree
	EXPECT_EQ(static_cast<uint32>(GenericError::NOENT),
			  lerror(client.call(styxe::_9P2000L::Request::Link{RootFid, 2, "back"})));
}


//----------------------------------------------------------------------------------------------------------------------
// Syncing and locks
//----------------------------------------------------------------------------------------------------------------------

namespace {

using styxe::_9P2000L::LockStatus;
using styxe::_9P2000L::LockType;

/// Create a file, unless it exists, and open it as fid 2 of a new Linux client.
void openShared(Client& client) {
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "shared")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(
					client.call(styxe::_9P2000L::Request::LOpen{2, LinuxReadWrite})));
}

byte lock(Client& client, byte type, uint64 start = 0, uint64 length = 0) {
	auto const response = client.call(styxe::_9P2000L::Request::Lock{2, type, 0, start, length, 42, "host"});
	auto const status = std::get_if<styxe::_9P2000L::Response::Lock>(&response);
	return status ? status->status : byte{0xFF};  // Not a status at all
}

}  // anonymous namespace


TEST_F(TestSession, fsyncNeedsDriverSupport) {
	createBroken("broken", BrokenFs::FailingRead);
	listen();
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);

	// RamFS has nothing to sync
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
					client.call(styxe::_9P2000L::Request::LCreate{2, "notes", LinuxReadWrite, 0644, 0})));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.call(styxe::_9P2000L::Request::FSync{2, 0})));

	// A driver that does not promise durability must not seem to
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "broken")));
	EXPECT_EQ(static_cast<uint32>(GenericError::BADF),
			  lerror(client.call(styxe::_9P2000L::Request::FSync{3, 0})));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{3, LinuxReadWrite})));
	EXPECT_EQ(95U, lerror(client.call(styxe::_9P2000L::Request::FSync{3, 0})));
}

TEST_F(TestSession, locksConflictBetweenSessions) {
	listen();
	auto base = connect();
	createInRoot(base, "shared", 0666);
	auto first = connect("owner", styxe::_9P2000L::kProtocolVersion);
	auto second = connect("owner", styxe::_9P2000L::kProtocolVersion);
	openShared(first);
	openShared(second);

	// Both clients use the same host name and process id: they are still not the same owner
	EXPECT_EQ(LockStatus::SUCCESS, lock(first, LockType::WriteLock, 10, 10));
	EXPECT_EQ(LockStatus::SUCCESS, lock(first, LockType::WriteLock, 10, 10));
	EXPECT_EQ(LockStatus::BLOCKED, lock(second, LockType::ReadLock, 0, 0));
	EXPECT_EQ(LockStatus::SUCCESS, lock(second, LockType::WriteLock, 20, 0));

	auto const held = second.call(styxe::_9P2000L::Request::GetLock{2, LockType::WriteLock, 0, 0, 1, "me"});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetLock>(held));
	auto const& holder = std::get<styxe::_9P2000L::Response::GetLock>(held);
	EXPECT_EQ(LockType::WriteLock, holder.type);
	EXPECT_EQ(10U, holder.start);
	EXPECT_EQ(10U, holder.length);
	EXPECT_EQ(42U, holder.proc_id);
	EXPECT_EQ(StringView{"host"}, holder.client_id);

	EXPECT_EQ(LockStatus::SUCCESS, lock(first, LockType::Unlock, 10, 10));
	EXPECT_EQ(LockStatus::SUCCESS, lock(second, LockType::ReadLock, 0, 20));
	auto const free = second.call(styxe::_9P2000L::Request::GetLock{2, LockType::WriteLock, 0, 0, 42, "host"});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetLock>(free));
	EXPECT_EQ(LockType::Unlock, std::get<styxe::_9P2000L::Response::GetLock>(free).type);
}

TEST_F(TestSession, locksAreReleasedByClunkAndDisconnect) {
	listen();
	auto base = connect();
	createInRoot(base, "shared", 0666);
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
	openShared(client);
	{
		auto other = connect("owner", styxe::_9P2000L::kProtocolVersion);
		openShared(other);
		ASSERT_EQ(LockStatus::SUCCESS, lock(other, LockType::WriteLock));
		ASSERT_EQ(LockStatus::BLOCKED, lock(client, LockType::WriteLock));

		ASSERT_TRUE(is<styxe::Response::Clunk>(other.call(styxe::Request::Clunk{2})));
		EXPECT_EQ(LockStatus::SUCCESS, lock(client, LockType::WriteLock));
		EXPECT_EQ(LockStatus::SUCCESS, lock(client, LockType::Unlock));

		openShared(other);
		ASSERT_EQ(LockStatus::SUCCESS, lock(other, LockType::WriteLock));
	}
	runServer();
	EXPECT_EQ(LockStatus::SUCCESS, lock(client, LockType::WriteLock));
}

TEST_F(TestSession, locksAreKeptForAClientThatReturns) {
	listen();
	auto base = connect();
	createInRoot(base, "shared", 0666);
	auto const ask = [](Client& client, StringView name, byte type, uint32 flags) {
		auto const response = client.call(styxe::_9P2000L::Request::Lock{2, type, flags, 0, 0, 42, name});
		auto const status = std::get_if<styxe::_9P2000L::Response::Lock>(&response);
		return status ? status->status : byte{0xFF};
	};
	constexpr uint32 Keep = 4;
	constexpr uint32 Reclaim = Keep | styxe::_9P2000L::LockFlags::RECLAIM;
	constexpr uint32 Recent = Reclaim | 8;

	auto other = connect("owner", styxe::_9P2000L::kProtocolVersion);
	openShared(other);
	{
		auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
		openShared(client);
		ASSERT_EQ(LockStatus::SUCCESS, ask(client, "a", LockType::WriteLock, Keep));
	}
	runServer();
	EXPECT_EQ(LockStatus::BLOCKED, ask(other, "b", LockType::WriteLock, Keep));
	EXPECT_EQ(LockStatus::Failed, ask(other, "b", LockType::WriteLock, Recent));
	{
		auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
		openShared(client);
		EXPECT_EQ(LockStatus::SUCCESS, ask(client, "a", LockType::WriteLock, Reclaim));
		EXPECT_EQ(LockStatus::BLOCKED, ask(other, "b", LockType::WriteLock, Keep));

		// Whoever closes the file has not lost it
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
		EXPECT_EQ(LockStatus::SUCCESS, ask(other, "b", LockType::WriteLock, Keep));
		EXPECT_EQ(LockStatus::SUCCESS, ask(other, "b", LockType::Unlock, Keep));

		// Somebody else has had it since, or can have had it
		openShared(client);
		EXPECT_EQ(LockStatus::Failed, ask(client, "a", LockType::WriteLock, Recent));
		EXPECT_EQ(LockStatus::Failed, ask(client, "a", LockType::WriteLock, Reclaim));
	}
}


namespace {

using namespace std::chrono_literals;

struct TestLockWaits : public TestSession {
	static constexpr styxe::Fid File = 2;

	void SetUp() override {
		_config.lockWait = 60s;	 // Only for a test that wants it to end
	}

	void begin() {
		listen();
		auto base = connect();
		createInRoot(base, "shared", 0666);
	}

	Client connectToFile() {
		auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
		openShared(client);
		return client;
	}

	static styxe::_9P2000L::Request::Lock waitingFor(byte type, uint32 process = 42, uint64 start = 0,
													 uint64 length = 0) {
		return {File, type, styxe::_9P2000L::LockFlags::BLOCK, start, length, process, "host"};
	}

	bool isAnswered(Client const& client) {
		runServer();
		return client.hasResponse();
	}

	static bool isServed(Client& client) {
		return is<styxe::_9P2000L::Response::GetAttr>(
			client.call(styxe::_9P2000L::Request::GetAttr{File, styxe::_9P2000L::AttributesMask::GET_ALL}));
	}

	/// Receive the answer to a request for a lock.
	static byte statusOf(Client& client, styxe::Tag tag) {
		auto const response = client.receive();
		auto const status	= std::get_if<styxe::_9P2000L::Response::Lock>(&response);
		return (status && client.receivedTag() == tag) ? status->status : byte{0xFF};
	}
};

}  // anonymous namespace


TEST_F(TestLockWaits, lockIsHandedOver) {
	begin();
	auto holder = connectToFile();
	auto client = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));
	EXPECT_EQ(LockStatus::BLOCKED, lock(client, LockType::WriteLock));  // It has not said that it waits

	auto const tag = client.post(waitingFor(LockType::WriteLock));
	EXPECT_FALSE(isAnswered(client));
	EXPECT_TRUE(isServed(client));  // Other requests do not wait for it
	EXPECT_FALSE(isAnswered(client));
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock));
	EXPECT_TRUE(isAnswered(client));
	EXPECT_EQ(LockStatus::SUCCESS, statusOf(client, tag));
	EXPECT_EQ(LockStatus::BLOCKED, lock(holder, LockType::ReadLock));
}

TEST_F(TestLockWaits, itDoesNotMatterHowTheLockIsReleased) {
	begin();
	auto	   client		= connectToFile();
	auto	   holder		= std::optional<Client>{connectToFile()};
	auto const isHandedOver = [&](byte type, auto release) {
		if (lock(*holder, LockType::WriteLock) != LockStatus::SUCCESS) {
			return false;
		}
		auto const tag = client.post(waitingFor(type));
		if (isAnswered(client)) {
			return false;
		}
		release();
		return isAnswered(client) && statusOf(client, tag) == LockStatus::SUCCESS &&
			   lock(client, LockType::Unlock) == LockStatus::SUCCESS;
	};

	EXPECT_TRUE(isHandedOver(LockType::ReadLock, [&]() { lock(*holder, LockType::ReadLock); }));  // Shared from now on
	EXPECT_TRUE(isHandedOver(LockType::WriteLock, [&]() { holder->call(styxe::Request::Clunk{File}); }));
	openShared(*holder);
	EXPECT_TRUE(isHandedOver(LockType::WriteLock, [&]() { holder.reset(); }));
}

TEST_F(TestLockWaits, severalWait) {
	begin();
	auto holder = connectToFile();
	auto first	= connectToFile();
	auto second = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock, 0, 20));

	// Two of one client, and one of another
	auto const tag	 = first.post(waitingFor(LockType::WriteLock, 1, 0, 10));
	auto const other = first.post(waitingFor(LockType::WriteLock, 2, 10, 10));
	auto const last	 = second.post(waitingFor(LockType::WriteLock, 3, 0, 10));
	EXPECT_FALSE(isAnswered(first));
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock, 10, 10));
	EXPECT_EQ(LockStatus::SUCCESS, statusOf(first, other));
	EXPECT_FALSE(isAnswered(first));
	EXPECT_FALSE(isAnswered(second));

	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock));
	EXPECT_EQ(LockStatus::SUCCESS, statusOf(first, tag));
	EXPECT_FALSE(isAnswered(second));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::Lock>(
		first.call(styxe::_9P2000L::Request::Lock{File, LockType::Unlock, 0, 0, 10, 1, "host"})));
	EXPECT_EQ(LockStatus::SUCCESS, statusOf(second, last));
}

TEST_F(TestLockWaits, waitingEnds) {
	_config.lockWait = 100ms;
	begin();
	auto holder = connectToFile();
	auto client = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));

	auto const startedAt = std::chrono::steady_clock::now();
	auto const tag		 = client.post(waitingFor(LockType::WriteLock));
	EXPECT_EQ(LockStatus::BLOCKED, statusOf(client, tag));
	EXPECT_LE(100ms, std::chrono::steady_clock::now() - startedAt);

	// Nothing is left of it
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock));
	EXPECT_FALSE(isAnswered(client));
	EXPECT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));
}

TEST_F(TestLockWaits, noWaitingIfThatIsTurnedOff) {
	_config.lockWait = 0ms;
	begin();
	auto holder = connectToFile();
	auto client = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));
	EXPECT_EQ(LockStatus::BLOCKED, statusOf(client, client.post(waitingFor(LockType::WriteLock))));
}

TEST_F(TestLockWaits, clientCanGiveUp) {
	begin();
	auto holder = connectToFile();
	auto client = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));

	// The answer to the flush comes last: the client can use the tag again then
	auto	   tag	 = client.post(waitingFor(LockType::WriteLock));
	auto const flush = client.post(styxe::Request::Flush{tag});
	EXPECT_EQ(LockStatus::BLOCKED, statusOf(client, tag));
	EXPECT_TRUE(is<styxe::Response::Flush>(client.receive()));
	EXPECT_EQ(flush, client.receivedTag());

	// Without the file, there can be no lock of it
	tag = client.post(waitingFor(LockType::WriteLock));
	client.post(styxe::Request::Clunk{File});
	auto isOver	  = false;
	auto isClosed = false;
	for (int i = 0; i < 2; ++i) {
		auto const response = client.receive();
		auto const status	= std::get_if<styxe::_9P2000L::Response::Lock>(&response);
		isOver				= isOver || (status && status->status == LockStatus::BLOCKED);
		isClosed			= isClosed || is<styxe::Response::Clunk>(response);
	}
	EXPECT_TRUE(isOver);
	EXPECT_TRUE(isClosed);

	{
		auto gone = connectToFile();
		gone.post(waitingFor(LockType::WriteLock));
		EXPECT_FALSE(isAnswered(gone));
	}
	runServer();
	EXPECT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock));
	EXPECT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));  // None of them has got it
}

TEST_F(TestLockWaits, newSessionEndsThem) {
	begin();
	auto holder = connectToFile();
	auto client = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));
	client.post(waitingFor(LockType::WriteLock));
	EXPECT_FALSE(isAnswered(client));

	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner")));  // It proposes a version first
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock));
	EXPECT_FALSE(isAnswered(client));
	EXPECT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));
}

TEST_F(TestLockWaits, theirNumberIsLimited) {
	begin();
	auto holder = connectToFile();
	auto client = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));
	for (uint32 i = 0; i < impl::ClientSession::MaxLockWaits; ++i) {
		client.post(waitingFor(LockType::ReadLock, i));
	}
	EXPECT_FALSE(isAnswered(client));
	EXPECT_EQ(LockStatus::BLOCKED, statusOf(client, client.post(waitingFor(LockType::ReadLock, 1000))));

	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock));
	for (uint32 i = 0; i < impl::ClientSession::MaxLockWaits; ++i) {
		EXPECT_TRUE(is<styxe::_9P2000L::Response::Lock>(client.receive()));
	}
}

TEST_F(TestLockWaits, waitingIsNotIdle) {
	_config.idleTimeout = 200ms;
	_config.lockWait	= 500ms;
	begin();
	auto holder = connectToFile();
	auto client = connectToFile();
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::WriteLock));
	auto const tag = client.post(waitingFor(LockType::WriteLock));
	auto const end = std::chrono::steady_clock::now() + 400ms;
	while (std::chrono::steady_clock::now() < end) {
		ASSERT_TRUE(isServed(holder));
		_iocontext.run_for(20ms);
	}
	ASSERT_EQ(LockStatus::SUCCESS, lock(holder, LockType::Unlock));
	EXPECT_EQ(LockStatus::SUCCESS, statusOf(client, tag));
}


TEST_F(TestSession, invalidLockRequestsFail) {
	_config.maxLocks = 2;
	listen();
	auto base = connect();
	createInRoot(base, "shared", 0666);
	auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);

	auto const errorOf = [&client](byte type, uint64 start, uint64 length) {
		return lerror(client.call(styxe::_9P2000L::Request::Lock{2, type, 0, start, length, 42, "host"}));
	};
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "shared")));
	EXPECT_EQ(static_cast<uint32>(GenericError::BADF), errorOf(LockType::WriteLock, 0, 0));  // Not open
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, LinuxReadWrite})));
	EXPECT_EQ(static_cast<uint32>(GenericError::INVAL), errorOf(7, 0, 0));
	EXPECT_EQ(static_cast<uint32>(GenericError::INVAL), errorOf(LockType::WriteLock, 2, ~uint64{0}));

	EXPECT_EQ(LockStatus::SUCCESS, lock(client, LockType::WriteLock, 0, 1));
	EXPECT_EQ(LockStatus::SUCCESS, lock(client, LockType::WriteLock, 2, 1));
	EXPECT_EQ(static_cast<uint32>(SystemErrors::NoLock), errorOf(LockType::WriteLock, 4, 1));
}


//----------------------------------------------------------------------------------------------------------------------
// Limits and the lifecycle of sessions
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, disconnectRemovesFilesOpenedWithRemoveOnClose) {
	listen();
	{
		auto client = connect();
		writeFile(client, "temporary", "hello");
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "temporary")));
		ASSERT_TRUE(is<styxe::Response::Open>(
						client.call(styxe::Request::Open{2, styxe::OpenMode::READ | styxe::OpenMode::RCLOSE})));
	}
	ASSERT_TRUE(exists("temporary"));
	runServer();
	EXPECT_FALSE(exists("temporary"));
}

TEST_F(TestSession, numberOfFidsIsLimited) {
	_config.maxFids = 3;
	listen();
	auto client = connect();
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3)));
	EXPECT_TRUE(isError(client.walk(RootFid, 4)));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(3, 3)));  // Needs no new fid

	EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 4)));
	EXPECT_TRUE(isError(client.walk(RootFid, styxe::kNoFID)));
}

TEST_F(TestSession, numberOfConnectionsIsLimited) {
	_config.maxConnections = 2;
	listen();
	auto first = connect();
	{
		auto second = connect();
		auto third = Client{_iocontext, _socketPath};
		EXPECT_TRUE(third.isClosed());
		EXPECT_TRUE(is<styxe::Response::Walk>(second.walk(RootFid, 2)));
	}

	// A session that has ended makes room for another
	runServer();
	auto fourth = connect();
	EXPECT_TRUE(is<styxe::Response::Walk>(fourth.walk(RootFid, 2)));
}

TEST_F(TestSession, peersThatStallAreDisconnected) {
	_config.requestTimeout = std::chrono::milliseconds{50};
	_config.stallTimeout = std::chrono::milliseconds{50};
	listen();

	auto silent = Client{_iocontext, _socketPath};
	EXPECT_TRUE(silent.isClosed());

	// A request that is begun must be completed
	auto client = connect();
	byte const header[] = {100, 0, 0, 0, 116, 1, 0};
	client.send(wrapMemory(header));
	EXPECT_TRUE(client.isClosed());

	// An attached session may be idle
	auto idle = connect();
	_iocontext.run_for(std::chrono::milliseconds{150});
	EXPECT_TRUE(is<styxe::Response::Walk>(idle.walk(RootFid, 2)));
}

TEST_F(TestSession, slowRequestsAreCompleted) {
	constexpr auto Limit = std::chrono::milliseconds{200};
	constexpr auto Pause = std::chrono::milliseconds{50};
	constexpr int  Pieces = 12;

	auto metrics = RecordedMetrics{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, nullptr, &metrics};
	_config.stallTimeout = Limit;
	listen(server, true);
	auto client = connectForLarge();
	createInRoot(client, "notes", 0644);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::WRITE})));

	// With the buffer of the session, and with one that is lent
	auto const sizes = {size_t{3000}, size_t{30000}};
	for (auto const size : sizes) {
		auto const content = std::string(size, 'x');
		ASSERT_TRUE(client.postSlowly(styxe::Request::Write{{2, 0}, wrapMemory(content.data(), content.size())},
									  size / Pieces, Pause));
		EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	}

	auto const writes = metrics.of("TWrite");
	ASSERT_EQ(sizes.size(), writes.size());
	for (auto const& report : writes) {
		EXPECT_GE(report.receiving, 2 * Limit);
		EXPECT_LT(report.total, Limit);
	}
	EXPECT_EQ(0, metrics.of("TWalk")[0].receiving.count());  // It arrived whole
	EXPECT_EQ(0, metrics.count(ClientEvent::TimedOut));
	server.terminate();
}

TEST_F(TestSession, requestsMustNotStopArriving) {
	auto metrics = RecordedMetrics{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, nullptr, &metrics};
	_config.stallTimeout = std::chrono::milliseconds{200};
	listen(server, true);
	auto const content = std::string(30000, 'x');
	auto const write = styxe::Request::Write{{2, 0}, wrapMemory(content.data(), content.size())};

	// Something arrives all the time, but less than MinRequestRate
	auto trickling = connectForLarge();
	auto const begin = std::chrono::steady_clock::now();
	EXPECT_FALSE(trickling.postSlowly(write, 1, std::chrono::milliseconds{10}));
	EXPECT_LT(std::chrono::steady_clock::now() - begin, std::chrono::seconds{2});
	EXPECT_EQ(1, metrics.count(ClientEvent::TimedOut));

	// Nothing arrives after the first half
	auto stalled = connectForLarge();
	byte const header[] = {0, 100, 0, 0, 118, 1, 0};
	stalled.send(wrapMemory(header));
	runServer();
	stalled.send(wrapMemory(content.data(), 12000));
	EXPECT_TRUE(stalled.isClosed());
	EXPECT_EQ(2, metrics.count(ClientEvent::TimedOut));
	runServer();
	EXPECT_EQ(0U, server.buffers().lentCount());
	server.terminate();
}

TEST_F(TestSession, idleSessionsCanBeLimited) {
	_config.idleTimeout = std::chrono::milliseconds{50};
	listen();
	auto client = connect();
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	EXPECT_TRUE(client.isClosed());
}

TEST_F(TestSession, eachRequestMovesTheIdleLimit) {
	constexpr auto IdleLimit = std::chrono::milliseconds{300};
	_config.idleTimeout = IdleLimit;
	listen();
	auto client = connect();
	auto const begin = std::chrono::steady_clock::now();
	while (std::chrono::steady_clock::now() - begin < 3 * IdleLimit) {
		_iocontext.run_for(IdleLimit / 6);
		ASSERT_TRUE(is<styxe::Response::Stat>(client.call(styxe::Request::Stat{RootFid})));
	}

	auto const lastRequest = std::chrono::steady_clock::now();
	EXPECT_TRUE(client.isClosed());
	EXPECT_LE(IdleLimit * 9 / 10, std::chrono::steady_clock::now() - lastRequest);
}

#ifndef _WIN32  // There is no limit to reach there

TEST_F(TestSession, listenerRecoversFromAcceptErrors) {
	if (IsSanitized) {
		GTEST_SKIP() << "sanitizers need file descriptors of their own, and abort without them";
	}

	/// Takes all file descriptors away, until the server reports that it has none to accept a connection with.
	struct Exhauster final : public LogSink {
		void exhaust() {
			ASSERT_EQ(0, getrlimit(RLIMIT_NOFILE, &original));
			auto const nextDescriptor = dup(0);
			ASSERT_GE(nextDescriptor, 0);
			close(nextDescriptor);
			auto exhausted = original;
			exhausted.rlim_cur = nextDescriptor;
			ASSERT_EQ(0, setrlimit(RLIMIT_NOFILE, &exhausted));
		}

		void write(LogLevel level, StringView) noexcept override {
			if (level == LogLevel::Failure) {
				setrlimit(RLIMIT_NOFILE, &original);
				errors += 1;
			}
		}

		rlimit	original{};
		int		errors{0};
	};

	auto log = Exhauster{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, &log};
	ASSERT_TRUE(server.listen(DialString{kProtocolUnix, StringView{_socketPath.c_str()}, {}}, Server::Config{}).isOk());
	auto client = std::make_unique<Client>(_iocontext, _socketPath);
	log.exhaust();
	auto const giveUpAt = std::chrono::steady_clock::now() + std::chrono::seconds{5};
	while (log.errors == 0 && std::chrono::steady_clock::now() < giveUpAt) {
		_iocontext.run_one_for(std::chrono::seconds{1});
	}
	EXPECT_EQ(1, log.errors);

	// macOS and Valgrind can drop a connection on descriptor exhaustion. Linux normally leaves it queued.
	if (client->wasDropped()) {
		client = std::make_unique<Client>(_iocontext, _socketPath);
	}
	EXPECT_TRUE(is<styxe::Response::Version>(client->negotiate(styxe::kProtocolVersion)));
	EXPECT_EQ(1U, server.takeStats().sessions);
}

#endif  // _WIN32

TEST_F(TestSession, serverClosesFilesWhenItEnds) {
	auto const path = _directory.file("other");
	std::unique_ptr<Client> client;
	{
		kasofs::Vfs vfs{Owner, kasofs::FilePermissions{0755}};
		auto const maybeRamFs = vfs.registerFilesystem<kasofs::RamFS>(4096);
		ASSERT_TRUE(maybeRamFs.isOk());
		TestServer server{_iocontext, vfs};

		Auth::Policy::ACL acl{{"*", "*"}, std::make_unique<TestUsers>()};
		Server::Config config;
		config.authPolicy = Auth::Policy{makeArrayOf<Auth::Policy::ACL>(mv(acl)).moveResult()};
		config.newFileKind = Server::NodeKind{*maybeRamFs, kasofs::RamFS::kNodeType};
		ASSERT_TRUE(server.listen(DialString{kProtocolUnix, StringView{path.c_str()}, {}}, mv(config)).isOk());

		client = std::make_unique<Client>(_iocontext, path);
		ASSERT_TRUE(is<styxe::Response::Attach>(client->attach("owner")));
		ASSERT_TRUE(is<styxe::Response::Walk>(client->walk(RootFid, 2)));
		ASSERT_TRUE(is<styxe::Response::Create>(
						client->call(styxe::Request::Create{2, "open", 0644, styxe::OpenMode::RDWR})));
	}
	EXPECT_TRUE(client->isClosed());
}


#if !defined(_WIN32)  // There are no descriptors to wait for there

//----------------------------------------------------------------------------------------------------------------------
// Requests that wait for a device, without a thread
//----------------------------------------------------------------------------------------------------------------------

namespace {

constexpr auto const InterruptedError = static_cast<uint32>(GenericError::INTR);
constexpr auto const CanceledError = static_cast<uint32>(SystemErrors::CANCELED);
constexpr auto const BusyError = static_cast<uint32>(GenericError::BUSY);

struct TestParked : public TestSession {
	static constexpr styxe::Fid File = 2;
	static constexpr size_t MaxWaits = impl::ClientSession::MaxFileWaits;

	void SetUp() override {
		auto const maybeFs = _vfs.registerFilesystem<deviceFs::DeviceFs>(_device);
		ASSERT_TRUE(maybeFs.isOk());
		ASSERT_TRUE(_vfs.mknode(_vfs.rootId(), "device", *maybeFs, 1, Owner, kasofs::FilePermissions{0666}).isOk());
	}

	void TearDown() override {
		_device->holdWrites(false);
		TestSession::TearDown();
		EXPECT_EQ(0U, _device->waiting());  // Nothing is left of a session
		EXPECT_EQ(0, _device->threads());
	}

	static void openDevice(Client& client, styxe::Fid fid = File) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, fid, "device")));
		ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(
						client.call(styxe::_9P2000L::Request::LOpen{fid, LinuxReadWrite})));
	}

	Client open() {
		auto client = connect("owner", styxe::_9P2000L::kProtocolVersion);
		openDevice(client);
		return client;
	}

	static styxe::Tag postRead(Client& client, uint32 count = 64, styxe::Fid fid = File) {
		return client.post(styxe::Request::Read{fid, 0, count});
	}

	static styxe::Tag postWrite(Client& client) {
		return client.post(styxe::Request::Write{{File, 0}, StringView{"x"}.view()});
	}

	static styxe::Tag postSync(Client& client) { return client.post(styxe::_9P2000L::Request::FSync{File, 0}); }

	bool isAnswered(Client const& client) {
		runServer();
		return client.hasResponse();
	}

	static bool isServed(Client& client) {
		return is<styxe::_9P2000L::Response::GetAttr>(
			client.call(styxe::_9P2000L::Request::GetAttr{RootFid, styxe::_9P2000L::AttributesMask::GET_ALL}));
	}

	/// Receive the answer to a read.
	static std::string dataOf(Client& client, styxe::Tag tag) {
		auto const response = client.receive();
		auto const* const read = std::get_if<styxe::Response::Read>(&response);
		return read && client.receivedTag() == tag
				? std::string{static_cast<char const*>(read->data.dataAddress()), read->data.size()}
				: std::string{"no data"};
	}

	/// Receive an error. @return Its number, or 0 if it is another answer.
	static uint32 errorOf(Client& client, styxe::Tag tag) {
		auto const response = client.receive();
		auto const* const error = std::get_if<styxe::_9P2000L::Response::LError>(&response);
		return error && client.receivedTag() == tag ? error->ecode : 0;
	}

	template <typename Response>
	static bool receives(Client& client, styxe::Tag tag) {
		return is<Response>(client.receive()) && client.receivedTag() == tag;
	}

	std::shared_ptr<deviceFs::Device>	_device{std::make_shared<deviceFs::Device>()};
};

}  // anonymous namespace


TEST_F(TestParked, readWaitsForData) {
	listen();
	auto client = open();
	auto tag = postRead(client);
	EXPECT_FALSE(isAnswered(client));
	EXPECT_TRUE(isServed(client));  // It holds nothing up
	EXPECT_EQ(1U, server().takeStats().parked.now);
	EXPECT_EQ(0U, server().takeStats().fileWork.now);

	_device->arrive("news");
	EXPECT_EQ("news", dataOf(client, tag));
	EXPECT_EQ(0U, server().takeStats().parked.now);

	_device->arrive("more");
	EXPECT_EQ("more", dataOf(client, postRead(client)));  // At once
	tag = postRead(client);
	EXPECT_FALSE(isAnswered(client));
	_device->arrive("again");
	EXPECT_EQ("again", dataOf(client, tag));
}

TEST_F(TestParked, dataFromAnotherThreadWakesTheServer) {
	listen();
	auto client = open();
	auto source = std::thread{[this]() {
		for (auto i = 0; i < 100; ++i) {
			_device->arrive("x");
			std::this_thread::yield();
		}
	}};
	auto size = size_t{0};
	while (size < 100) {
		size += dataOf(client, postRead(client)).size();
	}
	source.join();
	EXPECT_EQ(100U, size);
}

/// More than there are threads, and than a session can have worked on at once.
TEST_F(TestParked, waitsTakeNeitherThreadsNorRequests) {
	_config.maxRequests = 2;
	listen();
	auto client = open();
	auto other = open();
	auto tags = std::vector<styxe::Tag>{};
	for (size_t i = 0; i < MaxWaits; ++i) {
		tags.push_back(postRead(client, 1));
	}
	EXPECT_FALSE(isAnswered(client));
	EXPECT_EQ(MaxWaits, server().takeStats().parked.now);
	EXPECT_TRUE(isServed(client));
	EXPECT_TRUE(receives<styxe::Response::Write>(other, postWrite(other)));  // This needs a thread

	EXPECT_EQ(BusyError, errorOf(client, postRead(client, 1)));  // There is a limit
	EXPECT_TRUE(isServed(client));
	_device->arrive(std::string(MaxWaits, 'x'));
	for (auto const tag : tags) {
		EXPECT_EQ("x", dataOf(client, tag));
	}
}

TEST_F(TestParked, noThreadsAreNeeded) {
	auto server = TestServer{_iocontext, _vfs};
	listen(server, true);
	auto client = open();
	auto const read = postRead(client);
	EXPECT_TRUE(isServed(client));
	_device->arrive("x");
	EXPECT_EQ("x", dataOf(client, read));

	EXPECT_TRUE(receives<styxe::Response::Write>(client, postWrite(client)));
	auto const sync = postSync(client);
	EXPECT_TRUE(isServed(client));
	_device->complete(1);
	EXPECT_TRUE(receives<styxe::_9P2000L::Response::FSync>(client, sync));
	server.terminate();
}

TEST_F(TestParked, anotherReaderCanBeFaster) {
	listen();
	auto first = open();
	auto second = open();
	auto const firstTag = postRead(first);
	runServer();
	auto const secondTag = postRead(second);
	runServer();
	_device->arrive("one");
	EXPECT_EQ("one", dataOf(first, firstTag));
	EXPECT_FALSE(isAnswered(second));  // It waits again
	_device->arrive("two");
	EXPECT_EQ("two", dataOf(second, secondTag));
}

TEST_F(TestParked, flushEndsAWait) {
	listen();
	auto client = open();
	auto const read = postRead(client);
	EXPECT_FALSE(isAnswered(client));
	auto const flush = client.post(styxe::Request::Flush{read});
	auto const flushOfFlush = client.post(styxe::Request::Flush{flush});
	EXPECT_EQ(InterruptedError, errorOf(client, read));
	EXPECT_TRUE(receives<styxe::Response::Flush>(client, flush));
	EXPECT_TRUE(receives<styxe::Response::Flush>(client, flushOfFlush));

	ASSERT_TRUE(receives<styxe::Response::Write>(client, postWrite(client)));
	auto const sync = postSync(client);
	auto const flushOfSync = client.post(styxe::Request::Flush{sync});
	EXPECT_EQ(InterruptedError, errorOf(client, sync));  // Not a success
	EXPECT_TRUE(receives<styxe::Response::Flush>(client, flushOfSync));

	// Nothing was read for the one that was given up, even if there is data by then
	auto const late = postRead(client);
	EXPECT_FALSE(isAnswered(client));
	client.post(styxe::Request::Flush{late});
	_device->arrive("kept");
	EXPECT_EQ(InterruptedError, errorOf(client, late));
	EXPECT_TRUE(is<styxe::Response::Flush>(client.receive()));
	EXPECT_EQ("kept", dataOf(client, postRead(client)));
}

TEST_F(TestParked, clunkEndsReads) {
	listen();
	auto client = open();
	openDevice(client, 3);
	auto const first = postRead(client);
	auto const second = postRead(client);
	auto const other = postRead(client, 64, 3);
	auto const clunk = client.post(styxe::Request::Clunk{File});
	EXPECT_EQ(CanceledError, errorOf(client, first));
	EXPECT_EQ(CanceledError, errorOf(client, second));
	EXPECT_TRUE(receives<styxe::Response::Clunk>(client, clunk));

	EXPECT_FALSE(isAnswered(client));
	_device->arrive("x");
	EXPECT_EQ("x", dataOf(client, other));

	// A removal clunks too, whatever comes of it
	auto const last = postRead(client, 64, 3);
	client.post(styxe::Request::Remove{3});
	auto isCanceled = false;
	for (int i = 0; i < 2; ++i) {
		auto const response = client.receive();
		auto const* const error = std::get_if<styxe::_9P2000L::Response::LError>(&response);
		isCanceled = isCanceled || (error && error->ecode == CanceledError && client.receivedTag() == last);
	}
	EXPECT_TRUE(isCanceled);
}

TEST_F(TestParked, syncWaitsForEarlierWrites) {
	listen();
	auto client = open();
	ASSERT_TRUE(receives<styxe::Response::Write>(client, postWrite(client)));
	auto const sync = postSync(client);
	EXPECT_FALSE(isAnswered(client));
	ASSERT_TRUE(receives<styxe::Response::Write>(client, postWrite(client)));  // It is not put off by this
	_device->complete(1);
	EXPECT_TRUE(receives<styxe::_9P2000L::Response::FSync>(client, sync));
	_device->complete(1);
	EXPECT_TRUE(receives<styxe::_9P2000L::Response::FSync>(client, postSync(client)));
}

/// All in one flight, as a client does that does not wait.
TEST_F(TestParked, writeSyncAndClunkCanBeSentTogether) {
	_device->holdWrites(true);
	listen();
	auto client = open();
	auto const write = postWrite(client);
	auto const sync = postSync(client);
	auto const clunk = client.post(styxe::Request::Clunk{File});
	EXPECT_TRUE(receives<styxe::Response::Clunk>(client, clunk));
	_device->complete(1);  // Nothing was accepted yet
	EXPECT_FALSE(isAnswered(client));
	EXPECT_EQ(0U, _device->waiting());  // A sync must not begin to wait before the write

	_device->holdWrites(false);
	EXPECT_TRUE(receives<styxe::Response::Write>(client, write));
	EXPECT_FALSE(isAnswered(client));
	EXPECT_EQ(1U, _device->waiting());
	_device->complete(1);
	EXPECT_TRUE(receives<styxe::_9P2000L::Response::FSync>(client, sync));
}

TEST_F(TestParked, clunkDoesNotEndASync) {
	listen();
	auto client = open();
	ASSERT_TRUE(receives<styxe::Response::Write>(client, postWrite(client)));
	auto const sync = postSync(client);
	EXPECT_FALSE(isAnswered(client));
	EXPECT_TRUE(receives<styxe::Response::Clunk>(client, client.post(styxe::Request::Clunk{File})));
	EXPECT_FALSE(isAnswered(client));
	_device->complete(1);
	EXPECT_TRUE(receives<styxe::_9P2000L::Response::FSync>(client, sync));
}

TEST_F(TestParked, flushOfASyncThatIsHeldForWrites) {
	_device->holdWrites(true);
	listen();
	auto client = open();
	auto const write = postWrite(client);
	auto const sync = postSync(client);
	auto const flush = client.post(styxe::Request::Flush{sync});
	EXPECT_FALSE(isAnswered(client));
	EXPECT_TRUE(isServed(client));
	_device->holdWrites(false);
	EXPECT_TRUE(receives<styxe::Response::Write>(client, write));
	EXPECT_EQ(InterruptedError, errorOf(client, sync));
	EXPECT_TRUE(receives<styxe::Response::Flush>(client, flush));
}

TEST_F(TestParked, deviceThatIsRemovedEndsThem) {
	listen();
	auto client = open();
	ASSERT_TRUE(receives<styxe::Response::Write>(client, postWrite(client)));
	auto const read = postRead(client);
	auto const sync = postSync(client);
	EXPECT_FALSE(isAnswered(client));
	_device->remove();
	auto const noDevice = static_cast<uint32>(GenericError::NODEV);
	EXPECT_EQ(noDevice, errorOf(client, read));
	EXPECT_EQ(noDevice, errorOf(client, sync));
	EXPECT_EQ("", dataOf(client, postRead(client)));
}

TEST_F(TestParked, newSessionEndsThem) {
	listen();
	auto client = open();
	postRead(client);
	EXPECT_FALSE(isAnswered(client));
	EXPECT_TRUE(is<styxe::Response::Attach>(client.attach("owner")));  // It proposes a version first, which drops them
	EXPECT_FALSE(isAnswered(client));
	EXPECT_EQ(0U, _device->waiting());

	// Another attach on its own answers them
	openDevice(client);
	auto const read = postRead(client);
	client.post(styxe::_9P2000U::Request::Attach{{RootFid, styxe::kNoFID, "owner", ""}, styxe::_9P2000U::kNonUid});
	auto isCanceled = false;
	for (int i = 0; i < 2; ++i) {
		auto const response = client.receive();
		auto const* const error = std::get_if<styxe::_9P2000L::Response::LError>(&response);
		isCanceled = isCanceled || (error && error->ecode == CanceledError && client.receivedTag() == read);
	}
	EXPECT_TRUE(isCanceled);
}

TEST_F(TestParked, clientsCanGoAway) {
	_device->holdWrites(true);
	listen();
	auto bystander = open();
	{
		auto client = open();
		postRead(client);
		postWrite(client);
		postSync(client);
		EXPECT_FALSE(isAnswered(client));
		EXPECT_EQ(1U, _device->waiting());
	}
	runServer();
	EXPECT_EQ(0U, _device->waiting());
	EXPECT_EQ(0U, server().takeStats().parked.now);
	_device->arrive("x");
	EXPECT_EQ("x", dataOf(bystander, postRead(bystander)));
}

TEST_F(TestParked, serverEndsAtOnce) {
	listen();
	auto client = open();
	for (int i = 0; i < 10; ++i) {
		postRead(client);
	}
	EXPECT_FALSE(isAnswered(client));
	auto const begunAt = std::chrono::steady_clock::now();
	server().terminate();
	EXPECT_GT(1s, std::chrono::steady_clock::now() - begunAt);
	EXPECT_EQ(0U, _device->waiting());
}

TEST_F(TestParked, tagOfAWaitIsInUse) {
	listen();
	auto client = open();
	auto const tag = postRead(client);
	EXPECT_FALSE(isAnswered(client));
	client.setNextTag(tag);
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Read{File, 0, 64}));
}

TEST_F(TestParked, waitingIsNotIdle) {
	_config.idleTimeout = 100ms;
	listen();
	auto client = open();
	auto const tag = postRead(client);
	_iocontext.run_for(300ms);
	_device->arrive("x");
	EXPECT_EQ("x", dataOf(client, tag));
}

/// Events can not be read twice. So none may be taken while there is no room for an answer.
TEST_F(TestParked, clientThatDoesNotReadLosesNothing) {
	listen();
	auto client = open();
	auto expected = std::vector<styxe::Tag>{};
	for (size_t i = 0; i < MaxWaits; ++i) {
		expected.push_back(postRead(client, 4));
	}
	EXPECT_FALSE(isAnswered(client));

	// Large answers fill the connection, as the client does not receive them yet. Requests are small, and all fit into it
	constexpr styxe::Fid Ram = 5;
	constexpr auto Count = 100;
	auto const data = std::string(7000, '-');
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, Ram)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
					client.call(styxe::_9P2000L::Request::LCreate{Ram, "large", LinuxReadWrite, 0644, 0})));
	ASSERT_TRUE(is<styxe::Response::Write>(
					client.call(styxe::Request::Write{{Ram, 0}, wrapMemory(data.data(), data.size())})));
	for (int i = 0; i < Count; ++i) {
		postRead(client, 7000, Ram);
	}
	runServer();

	auto sent = std::string{};
	for (int i = 0; i < 20; ++i) {
		auto const text = std::to_string(1000 + i);
		_device->arrive(text);
		sent += text;
		runServer();
	}
	EXPECT_LT(MaxWaits - 20, server().takeStats().parked.now);  // Some are ready, and have to wait for room

	auto received = std::string{};
	for (int i = 0; i < Count + 20; ++i) {
		auto const response = client.receive();
		if (auto const* const read = std::get_if<styxe::Response::Read>(&response)) {
			if (read->data.size() < data.size()) {
				received.append(static_cast<char const*>(read->data.dataAddress()), read->data.size());
			}
		}
	}
	EXPECT_EQ(sent, received);
}

TEST_F(TestParked, theyAreNotMeasured) {
	auto metrics = RecordedMetrics{};
	auto thread = ThreadPool{1};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), Workers{&thread, nullptr}, nullptr, &metrics};
	listen(server, true);
	auto client = open();
	auto const tag = postRead(client);
	EXPECT_FALSE(isAnswered(client));
	_device->arrive("x");
	EXPECT_EQ("x", dataOf(client, tag));
	runServer();
	EXPECT_EQ(0U, metrics.of("TRead").size());
	server.terminate();
}

#endif  // _WIN32


//----------------------------------------------------------------------------------------------------------------------
// Requests that wait for a disk
//----------------------------------------------------------------------------------------------------------------------

namespace {

struct TestSlowDisk : public TestSession {
	void SetUp() override {
		auto const maybeFs = _vfs.registerFilesystem<SlowFs>(_disk);
		ASSERT_TRUE(maybeFs.isOk());
		ASSERT_TRUE(_vfs.mknode(_vfs.rootId(), "slow", *maybeFs, 0, Owner, kasofs::FilePermissions{0666}).isOk());
	}

	void TearDown() override {
		_disk->release({1, 2, 3, 4, SlowFs::SyncOffset});  // Or the threads of a test that failed would never end
		TestSession::TearDown();
	}

	/// A client with the slow file open as fid 2.
	Client open(StringView version = styxe::kProtocolVersion) {
		auto client = connect("owner", version);
		EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "slow")));
		if (version == styxe::_9P2000L::kProtocolVersion) {
			EXPECT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, 2})));
		} else {
			EXPECT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::RDWR})));
		}
		return client;
	}

	static constexpr styxe::size_type LargeMessageSize = 1024 * 1024;
	static constexpr uint32 LargeCount = 500000;  //!< Only one of these fits into 1 MiB, beside what is left for others

	/// The same, with a client that can receive large messages.
	Client openLarge() {
		auto client = Client{_iocontext, _socketPath, styxe::kProtocolVersion, LargeMessageSize};
		EXPECT_TRUE(is<styxe::Response::Attach>(client.attach("owner", {}, LargeMessageSize)));
		EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "slow")));
		EXPECT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::RDWR})));
		return client;
	}

	/// Begin to read at an offset, and wait until a thread does it.
	styxe::Tag beginRead(Client& client, uint64 offset) {
		auto const tag = client.post(styxe::Request::Read{2, offset, 4});
		runServer();
		_disk->waitFor(offset);
		return tag;
	}

	static std::string receiveData(Client& client) {
		auto const response = client.receive();
		auto const* const read = std::get_if<styxe::Response::Read>(&response);
		return read
				? std::string{static_cast<char const*>(read->data.dataAddress()), read->data.size()}
				: std::string{"no data"};
	}

	static bool isAnswering(Client& client) {
		return is<styxe::Response::Stat>(client.call(styxe::Request::Stat{RootFid}));
	}

	/// Set the time of modification of the slow file.
	static styxe::_9P2000L::Request::SetAttr setTime(uint64 seconds) {
		styxe::_9P2000L::Request::SetAttr setattr{};
		setattr.fid = 2;
		setattr.valid = styxe::_9P2000L::SetAttributesMaks::SET_MTIME
				| styxe::_9P2000L::SetAttributesMaks::SET_MTIME_SET;
		setattr.mtime_sec = seconds;
		return setattr;
	}

	std::shared_ptr<SlowFs::Disk>	_disk{std::make_shared<SlowFs::Disk>()};
};

}  // anonymous namespace


TEST_F(TestSlowDisk, delaysNothingElse) {
	listen();
	auto client = open();
	auto other = open();
	auto const tag = beginRead(client, 1);

	EXPECT_TRUE(isAnswering(client));
	EXPECT_TRUE(isAnswering(other));

	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
	EXPECT_EQ(tag, client.receivedTag());
	EXPECT_TRUE(isAnswering(client));
}

TEST_F(TestSlowDisk, requestsAreAnsweredAsTheyAreDone) {
	listen();
	auto client = open();
	auto const first = beginRead(client, 1);
	auto const data = StringView{"some text"};
	auto const second = client.post(styxe::Request::Write{{2, 2}, data.view()});
	runServer();
	_disk->waitFor(2);

	_disk->release({2});
	auto const written = client.receive();
	ASSERT_TRUE(is<styxe::Response::Write>(written));
	EXPECT_EQ(9U, std::get<styxe::Response::Write>(written).count);
	EXPECT_EQ(second, client.receivedTag());

	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
	EXPECT_EQ(first, client.receivedTag());
}

TEST_F(TestSlowDisk, clunkDoesNotBreakAnEarlierRead) {
	listen();
	createInVfs("dir");
	auto client = open();
	auto const read = beginRead(client, 1);

	EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "dir")));  // The fid can be used for another file

	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
	EXPECT_EQ(read, client.receivedTag());
}

TEST_F(TestSlowDisk, syncCoversWritesThatArrivedBefore) {
	_disk->release({SlowFs::SyncOffset});
	listen();
	auto client = open(styxe::_9P2000L::kProtocolVersion);
	auto const data = StringView{"text"};
	auto const first = client.post(styxe::Request::Write{{2, 1}, data.view()});
	auto const second = client.post(styxe::Request::Write{{2, 2}, data.view()});
	auto const sync = client.post(styxe::_9P2000L::Request::FSync{2, 0});
	client.post(styxe::_9P2000L::Request::GetAttr{RootFid, styxe::_9P2000L::AttributesMask::GET_ALL});
	EXPECT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(client.receive()));  // Nothing else waits
	_disk->waitFor(1);
	_disk->waitFor(2);

	_disk->release({2});
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	EXPECT_EQ(second, client.receivedTag());
	runServer();
	EXPECT_FALSE(_disk->hasBegun(SlowFs::SyncOffset));

	_disk->release({1});
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	EXPECT_EQ(first, client.receivedTag());
	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.receive()));
	EXPECT_EQ(sync, client.receivedTag());
	EXPECT_TRUE(_disk->hasBegun(SlowFs::SyncOffset));
}

TEST_F(TestSlowDisk, syncDoesNotWaitForLaterWrites) {
	_disk->release({SlowFs::SyncOffset});
	listen();
	auto	   client	= open(styxe::_9P2000L::kProtocolVersion);
	auto const data		= StringView{"text"};
	auto const first	= client.post(styxe::Request::Write{{2, 1}, data.view()});
	auto const sync		= client.post(styxe::_9P2000L::Request::FSync{2, 0});
	auto const second	= client.post(styxe::Request::Write{{2, 2}, data.view()});
	auto const lastSync = client.post(styxe::_9P2000L::Request::FSync{2, 0});
	runServer();
	_disk->waitFor(1);
	_disk->waitFor(2);

	_disk->release({1});
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	EXPECT_EQ(first, client.receivedTag());
	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.receive()));
	EXPECT_EQ(sync, client.receivedTag());
	EXPECT_FALSE(client.hasResponse());

	_disk->release({2});
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	EXPECT_EQ(second, client.receivedTag());
	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.receive()));
	EXPECT_EQ(lastSync, client.receivedTag());
}

TEST_F(TestSlowDisk, attributesChangeAfterWritesThatArrivedBefore) {
	_disk->release({SlowFs::SyncOffset});
	listen();
	auto client = open(styxe::_9P2000L::kProtocolVersion);
	auto const data = StringView{"text"};
	auto const allAttributes = styxe::_9P2000L::AttributesMask::GET_ALL;
	client.post(styxe::Request::Write{{2, 1}, data.view()});
	client.post(styxe::Request::Write{{2, 2}, data.view()});
	client.post(setTime(1234));
	client.post(styxe::_9P2000L::Request::GetAttr{2, allAttributes});
	client.post(styxe::_9P2000L::Request::FSync{2, 0});
	runServer();
	_disk->waitFor(1);
	_disk->waitFor(2);

	_disk->release({1});
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	runServer();
	EXPECT_FALSE(client.hasResponse());  // Neither the change, nor what would show that it is missing

	_disk->release({2});
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(client.receive()));
	auto const attributes = client.receive();
	ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(attributes));
	EXPECT_EQ(1234U, std::get<styxe::_9P2000L::Response::GetAttr>(attributes).mtime_sec);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.receive()));
}

TEST_F(TestSlowDisk, attributesDoNotWaitForReads) {
	listen();
	auto client = open(styxe::_9P2000L::kProtocolVersion);
	beginRead(client, 1);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(client.call(setTime(1234))));
	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
}

TEST_F(TestSlowDisk, sessionCanEndWhileAttributesWait) {
	listen();
	auto client = open(styxe::_9P2000L::kProtocolVersion);
	client.post(styxe::Request::Write{{2, 1}, StringView{"text"}.view()});
	client.post(setTime(1234));
	runServer();
	_disk->waitFor(1);
	auto ending = server().terminateMeanwhile();
	EXPECT_TRUE(client.isClosed());	 // The client does not have to wait for the thread
	_disk->release({1});
	ending.join();
}

TEST_F(TestSlowDisk, newSessionDropsASyncThatWaits) {
	_disk->release({SlowFs::SyncOffset});
	listen();
	auto client = open(styxe::_9P2000L::kProtocolVersion);
	client.post(styxe::Request::Write{{2, 1}, StringView{"text"}.view()});
	client.post(styxe::_9P2000L::Request::FSync{2, 0});
	runServer();
	_disk->waitFor(1);
	client.post(styxe::Request::Version{MaxMessageSize, styxe::_9P2000L::kProtocolVersion});
	runServer();

	_disk->release({1});
	EXPECT_TRUE(is<styxe::Response::Version>(client.receive()));
	runServer();
	EXPECT_FALSE(client.hasResponse());
	EXPECT_FALSE(_disk->hasBegun(SlowFs::SyncOffset));
}

TEST_F(TestSlowDisk, flushIsAnsweredAfterItsRequest) {
	listen();
	auto client = open();
	auto const read = beginRead(client, 1);
	auto const flush = client.post(styxe::Request::Flush{read});
	auto const flushOfFlush = client.post(styxe::Request::Flush{flush});
	EXPECT_TRUE(is<styxe::Response::Flush>(client.call(styxe::Request::Flush{12345})));  // Nothing to wait for

	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
	EXPECT_EQ(read, client.receivedTag());
	EXPECT_TRUE(is<styxe::Response::Flush>(client.receive()));
	EXPECT_EQ(flush, client.receivedTag());
	EXPECT_TRUE(is<styxe::Response::Flush>(client.receive()));
	EXPECT_EQ(flushOfFlush, client.receivedTag());
	EXPECT_TRUE(isAnswering(client));
}

TEST_F(TestSlowDisk, timesOnThreadsAreReported) {
	constexpr auto Delay = std::chrono::milliseconds{20};
	auto metrics = RecordedMetrics{};
	auto thread = ThreadPool{1};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), Workers{&thread, nullptr},
							   nullptr, &metrics};
	listen(server, true);
	auto client = open();
	EXPECT_EQ(0U, server.takeStats().fileWork.now);

	beginRead(client, 1);
	client.post(styxe::Request::Read{2, 2, 4});  // It has to wait for the only thread
	runServer();
	auto const busy = server.takeStats();
	EXPECT_EQ(2U, busy.fileWork.now);
	EXPECT_EQ(2U, busy.fileWork.peak);
	std::this_thread::sleep_for(Delay);

	_disk->release({1, 2});
	EXPECT_EQ("1111", receiveData(client));
	EXPECT_EQ("2222", receiveData(client));
	runServer();
	auto const idle = server.takeStats();
	EXPECT_EQ(0U, idle.fileWork.now);
	EXPECT_EQ(2U, idle.fileWork.peak);
	EXPECT_EQ(0U, server.takeStats().fileWork.peak);

	auto const reads = metrics.of("TRead");
	ASSERT_EQ(2U, reads.size());
	EXPECT_TRUE(reads[0].usedThread);
	EXPECT_GE(reads[0].worked, Delay);
	EXPECT_LT(reads[0].queued, reads[0].worked);
	EXPECT_TRUE(reads[1].usedThread);
	EXPECT_GE(reads[1].queued, Delay);
	for (auto const& read : reads) {
		EXPECT_GE(read.total, read.queued + read.worked + read.sending);
	}

	// Work of a client that has left still counts, until it is done
	beginRead(client, 3);
	client.disconnect();
	runServer();
	EXPECT_EQ(1U, server.takeStats().fileWork.now);
	EXPECT_EQ(0U, server.takeStats().sessions);
	_disk->release({3});
	for (int i = 0; i < 1000 && server.takeStats().fileWork.now > 0; ++i) {
		_iocontext.run_one_for(std::chrono::milliseconds{5});
	}
	EXPECT_EQ(0U, server.takeStats().fileWork.now);
	EXPECT_EQ(2U, metrics.of("TRead").size());  // Nobody got an answer
}

TEST_F(TestSlowDisk, waitingForMemoryIsReported) {
	constexpr auto Delay = std::chrono::milliseconds{20};
	static auto memory = MemoryManager{LargeMessageSize};
	auto metrics = RecordedMetrics{};
	TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}, nullptr, &metrics};
	listen(server, true);
	auto first = openLarge();
	auto second = openLarge();
	auto const before = server.takeStats();
	EXPECT_EQ(LargeMessageSize, before.memoryLimit);
	EXPECT_GT(before.memoryUsed, 0U);

	first.post(styxe::Request::Read{2, 1, LargeCount});
	runServer();
	_disk->waitFor(1);
	second.post(styxe::Request::Read{2, 2, LargeCount});
	runServer();
	auto const busy = server.takeStats();
	EXPECT_EQ(1U, busy.waitForMemory.now);
	EXPECT_GE(busy.memoryUsed, before.memoryUsed + LargeCount);
	EXPECT_LE(busy.memoryUsed, busy.memoryLimit);

	std::this_thread::sleep_for(Delay);
	_disk->release({1, 2});
	EXPECT_EQ(std::string(LargeCount, '1'), receiveData(first));
	EXPECT_EQ(std::string(LargeCount, '2'), receiveData(second));
	runServer();
	auto const after = server.takeStats();
	EXPECT_EQ(0U, after.waitForMemory.now);
	EXPECT_EQ(1U, after.waitForMemory.peak);
	EXPECT_LT(after.memoryUsed, before.memoryUsed + LargeCount);  // Small buffers for a second request are kept

	auto const reads = metrics.of("TRead");
	ASSERT_EQ(2U, reads.size());
	EXPECT_LT(reads[0].memoryWait, Delay);
	EXPECT_GE(reads[1].memoryWait, Delay);
	EXPECT_GE(reads[1].total, reads[1].memoryWait);
	EXPECT_EQ(LargeCount, reads[1].bytesRead);

	server.terminate();
	runServer();
}

TEST_F(TestSlowDisk, writeThatWaitedForMemoryArrivedEarlier) {
	constexpr auto Delay = std::chrono::milliseconds{20};
	static auto memory = MemoryManager{LargeMessageSize};
	auto metrics = RecordedMetrics{};
	TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}, nullptr, &metrics};
	listen(server, true);
	auto first = openLarge();
	auto second = open();
	first.post(styxe::Request::Read{2, 1, LargeCount});
	runServer();
	_disk->waitFor(1);

	// The header of a write, which needs a large buffer. The rest follows once there is one
	auto writer = openLarge();
	auto const size = uint32{LargeCount + 23};
	auto message = std::vector<byte>(size);
	auto messageWriter = ByteWriter{wrapMemory(message.data(), message.size())};
	ASSERT_TRUE(messageWriter.writeLE(size).isOk());
	ASSERT_TRUE(messageWriter.writeLE(styxe::messageCodeOf<styxe::Request::Write>()).isOk());
	ASSERT_TRUE(messageWriter.writeLE(uint16{77}).isOk());
	ASSERT_TRUE(messageWriter.writeLE(uint32{2}).isOk());
	ASSERT_TRUE(messageWriter.writeLE(uint64{2}).isOk());
	ASSERT_TRUE(messageWriter.writeLE(uint32{LargeCount}).isOk());
	auto const all = wrapMemory(static_cast<byte const*>(message.data()), message.size());
	writer.send(all.slice(0, styxe::headerSize()));
	runServer();
	EXPECT_EQ(1U, server.takeStats().waitForMemory.now);
	std::this_thread::sleep_for(Delay);

	_disk->release({1, 2});
	EXPECT_EQ(std::string(LargeCount, '1'), receiveData(first));
	runServer();
	for (size_t sent = styxe::headerSize(); sent < size;) {  // In parts that fit into the socket: one thread does all
		auto const end = std::min<size_t>(size, sent + 32 * 1024);
		writer.send(all.slice(sent, end));
		sent = end;
		runServer();
	}
	EXPECT_TRUE(is<styxe::Response::Write>(writer.receive()));
	runServer();

	auto const writes = metrics.of("TWrite");
	ASSERT_EQ(1U, writes.size());
	EXPECT_EQ(LargeCount, writes[0].bytesWritten);
	EXPECT_GE(writes[0].memoryWait, Delay);
	EXPECT_GE(writes[0].total, writes[0].memoryWait);

	server.terminate();
	runServer();
}

TEST_F(TestSlowDisk, tagInUseIsIllFormed) {
	listen();
	auto client = open();
	auto const tag = beginRead(client, 1);
	client.setNextTag(tag);
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Stat{RootFid}));
}

TEST_F(TestSlowDisk, numberOfRequestsAtOnceIsLimited) {
	_config.maxRequests = 2;
	listen();
	auto client = open();
	beginRead(client, 1);
	beginRead(client, 2);
	client.post(styxe::Request::Stat{RootFid});
	runServer();
	EXPECT_FALSE(client.hasResponse());

	_disk->release({2});
	EXPECT_EQ("2222", receiveData(client));
	EXPECT_TRUE(is<styxe::Response::Stat>(client.receive()));
	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
}

TEST_F(TestSlowDisk, withoutMemoryForAnotherRequestSessionWaits) {
	// For a session and one request, but not for another one. An eighth is left to large messages
	static auto memory = MemoryManager{(sizeof(impl::ClientSession) + sizeof(impl::Job) * 2) * 8 / 7};
	TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}};
	listen(server, true);
	auto client = open();
	beginRead(client, 1);
	client.post(styxe::Request::Stat{RootFid});
	runServer();
	EXPECT_FALSE(client.hasResponse());

	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
	EXPECT_TRUE(is<styxe::Response::Stat>(client.receive()));

	server.terminate();
	runServer();
}

/// Without that, sessions that need a large buffer would end when the others have many requests in progress
TEST_F(TestSlowDisk, requestsInProgressLeaveMemoryForLargeMessages) {
	static auto memory = MemoryManager{LargeMessageSize};
	TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}};
	_config.maxRequests = 200;  // More than there is memory for
	listen(server, true);
	auto large = openLarge();
	auto others = std::vector<Client>{};
	for (int i = 0; i < 8; ++i) {
		others.push_back(open());
	}
	for (auto& client : others) {
		for (uint16 i = 0; i < _config.maxRequests; ++i) {
			client.post(styxe::Request::Read{2, 1, 4});
		}
		runServer();
	}
	EXPECT_GT(memory.size() + server.buffers().reservedSize(), LargeMessageSize / 2);

	large.post(styxe::Request::Read{2, 2, 60000});
	runServer();
	EXPECT_EQ(1U, server.buffers().lentCount());
	_disk->release({1, 2});
	EXPECT_EQ(std::string(60000, '2'), receiveData(large));
	for (auto& client : others) {
		for (uint16 i = 0; i < _config.maxRequests; ++i) {
			EXPECT_EQ("1111", receiveData(client));
		}
	}

	server.terminate();
	runServer();
}

TEST_F(TestSlowDisk, requestsWaitForMemoryInTheKernel) {
	static auto memory = MemoryManager{LargeMessageSize};
	TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}};
	_config.maxConnections = 300;
	listen(server, true);
	auto const data = std::string(4000, 'x');
	auto clients = std::vector<Client>{};
	for (int i = 0; i < 200; ++i) {
		clients.push_back(open());
	}
	for (auto& client : clients) {  // All of them together do not fit
		client.post(styxe::Request::Write{{2, 1}, wrapMemory(data.data(), data.size())});
	}
	runServer();
	EXPECT_LT(0U, server.buffers().takeWaiting().now);
	EXPECT_LE(memory.size() + server.buffers().reservedSize(), memory.capacity());

	_disk->release({1});
	for (auto& client : clients) {
		ASSERT_TRUE(is<styxe::Response::Write>(client.receive()));  // None was closed
	}
	runServer();
	EXPECT_EQ(0U, server.buffers().takeWaiting().now);

	server.terminate();
	runServer();
}

TEST_F(TestSlowDisk, sessionsWaitForLargeBuffersInLine) {
	static auto memory = MemoryManager{LargeMessageSize};
	{
		TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}};
		listen(server, true);
		auto first = openLarge();
		auto second = openLarge();
		auto third = openLarge();
		auto small = open();
		first.post(styxe::Request::Read{2, 1, LargeCount});
		runServer();
		_disk->waitFor(1);

		second.post(styxe::Request::Read{2, 2, LargeCount});
		second.post(styxe::Request::Stat{RootFid});
		runServer();
		third.post(styxe::Request::Read{2, 3, LargeCount});
		runServer();
		EXPECT_FALSE(second.hasResponse());  // Not even the second one: requests are handled in order
		EXPECT_EQ(1U, server.buffers().lentCount());
		EXPECT_TRUE(isAnswering(small));
		EXPECT_TRUE(isAnswering(first));

		_disk->release({1});
		EXPECT_EQ(std::string(LargeCount, '1'), receiveData(first));
		runServer();
		_disk->waitFor(2);
		EXPECT_FALSE(_disk->hasBegun(3));
		EXPECT_TRUE(is<styxe::Response::Stat>(second.receive()));

		_disk->release({2, 3});
		EXPECT_EQ(std::string(LargeCount, '2'), receiveData(second));
		EXPECT_EQ(std::string(LargeCount, '3'), receiveData(third));
		runServer();
		EXPECT_EQ(0U, server.buffers().lentCount());
		server.terminate();
		runServer();
	}
	EXPECT_EQ(0U, memory.size());
}

TEST_F(TestSlowDisk, clientsThatLeaveDoNotKeepOthersWaiting) {
	static auto memory = MemoryManager{LargeMessageSize};
	TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}};
	listen(server, true);
	auto last = openLarge();
	{
		auto first = openLarge();
		auto second = openLarge();
		first.post(styxe::Request::Read{2, 1, LargeCount});
		runServer();
		_disk->waitFor(1);
		second.post(styxe::Request::Read{2, 2, LargeCount});
		runServer();
		last.post(styxe::Request::Read{2, 3, LargeCount});
		runServer();
	}
	runServer();

	_disk->release({1, 2, 3});
	EXPECT_EQ(std::string(LargeCount, '3'), receiveData(last));
	runServer();
	EXPECT_EQ(0U, server.buffers().lentCount());
	server.terminate();
	runServer();
}

TEST_F(TestSlowDisk, serverCanEndWhileSessionsWaitForBuffers) {
	static auto memory = MemoryManager{LargeMessageSize};
	{
		TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}};
		listen(server, true);
		auto first = openLarge();
		auto second = openLarge();
		first.post(styxe::Request::Read{2, 1, LargeCount});
		runServer();
		_disk->waitFor(1);
		second.post(styxe::Request::Read{2, 2, LargeCount});
		runServer();
		EXPECT_EQ(1U, server.buffers().lentCount());

		auto ending = server.terminateMeanwhile();
		EXPECT_TRUE(second.isClosed());	 // The clients do not have to wait for the thread
		_disk->release({1});
		ending.join();
	}
	EXPECT_EQ(0U, memory.size());
	EXPECT_FALSE(_disk->hasBegun(2));
}

TEST_F(TestSlowDisk, withoutMemoryForALargeMessageSessionEnds) {
	static auto memory = MemoryManager{LargeCount};
	TestServer server{_iocontext, _vfs, memory, Workers{&_fileThreads, nullptr}};
	listen(server, true);
	auto client = openLarge();
	auto other = openLarge();
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Read{2, 1, LargeCount}));
	EXPECT_TRUE(isAnswering(other));
	server.terminate();
	runServer();
}

TEST_F(TestSlowDisk, strangersCanNotBorrowLargeBuffers) {
	listen();
	auto client = Client{_iocontext, _socketPath, styxe::kProtocolVersion, LargeMessageSize};
	ASSERT_TRUE(is<styxe::Response::Version>(client.negotiate(styxe::kProtocolVersion, LargeMessageSize)));
	byte const header[] = {0, 0, 2, 0, 104, 1, 0};  // An attach of 128 KiB
	client.send(wrapMemory(header));
	EXPECT_TRUE(client.isClosed());
}

TEST_F(TestSlowDisk, atLeastOneRequestIsNeeded) {
	_config.maxRequests = 0;
	EXPECT_TRUE(server().listen(DialString{kProtocolUnix, StringView{_socketPath.c_str()}, {}}, mv(_config)).isError());
}

TEST_F(TestSlowDisk, newSessionWaitsForTheOldOne) {
	listen();
	auto client = open();
	auto const first = beginRead(client, 1);
	beginRead(client, 2);
	auto const queued = client.post(styxe::Request::Write{{2, 3}, StringView{"late"}.view()});  // All threads are busy
	client.post(styxe::Request::Flush{first});
	client.post(styxe::Request::Version{MaxMessageSize, styxe::kProtocolVersion});
	runServer();
	EXPECT_FALSE(client.hasResponse());

	_disk->release({1, 2, 3});
	EXPECT_TRUE(is<styxe::Response::Version>(client.receive()));  // And no other response
	EXPECT_FALSE(_disk->hasBegun(3));

	client.setNextTag(queued);  // Free again
	EXPECT_TRUE(is<styxe::Response::Attach>(client.attach("owner")));
	EXPECT_TRUE(isAnswering(client));
}

TEST_F(TestSlowDisk, disconnectDropsWhatHasNotBegun) {
	listen();
	{
		auto client = open();
		beginRead(client, 1);
		beginRead(client, 2);
		client.post(styxe::Request::Write{{2, 3}, StringView{"late"}.view()});
		runServer();
	}
	runServer();

	_disk->release({1, 2, 3, 4});
	auto other = open();
	beginRead(other, 4);  // After the threads got to the write
	EXPECT_EQ("4444", receiveData(other));
	EXPECT_FALSE(_disk->hasBegun(3));
}

TEST_F(TestSlowDisk, serverCanEndDuringWork) {
	auto client = std::unique_ptr<Client>{};
	auto release = std::thread{};
	{
		TestServer server{_iocontext, _vfs, getSystemHeapMemoryManager(), Workers{&_fileThreads, nullptr}};
		listen(server, true);
		client = std::make_unique<Client>(open());
		beginRead(*client, 1);
		release = std::thread{[this]() {
			std::this_thread::sleep_for(std::chrono::milliseconds{50});
			_disk->release({1});
		}};
	}
	release.join();
	EXPECT_TRUE(client->isClosed());
}

TEST_F(TestSlowDisk, failuresAreReported) {
	listen();
	_disk->release({SlowFs::FailingOffset, SlowFs::ThrowingOffset, SlowFs::SyncOffset});

	auto client = open(styxe::_9P2000L::kProtocolVersion);
	auto const failed = client.call(styxe::Request::Read{2, SlowFs::FailingOffset, 4});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LError>(failed));
	EXPECT_EQ(static_cast<uint32>(GenericError::NOSPC), std::get<styxe::_9P2000L::Response::LError>(failed).ecode);
	auto const thrown = client.call(styxe::Request::Read{2, SlowFs::ThrowingOffset, 4});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LError>(thrown));
	EXPECT_EQ(static_cast<uint32>(GenericError::IO), std::get<styxe::_9P2000L::Response::LError>(thrown).ecode);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.call(styxe::_9P2000L::Request::FSync{2})));
}

TEST_F(TestSlowDisk, waitingClientIsNotIdle) {
	_config.idleTimeout = std::chrono::milliseconds{50};
	listen();
	auto client = open();
	beginRead(client, 1);
	_iocontext.run_for(std::chrono::milliseconds{150});
	_disk->release({1});
	EXPECT_EQ("1111", receiveData(client));
	EXPECT_TRUE(client.isClosed());  // Now it is
}

TEST_F(TestSlowDisk, withoutThreadsTheServerDoesTheWork) {
	TestServer server{_iocontext, _vfs};
	listen(server, true);
	auto client = open();
	EXPECT_EQ("SSSS", readAll(client, 2, 4));
	EXPECT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 1}, StringView{"x"}.view()})));
}


//----------------------------------------------------------------------------------------------------------------------
// News about changes
//----------------------------------------------------------------------------------------------------------------------

namespace {

constexpr StringLiteral ChangesVersion{"9P2000.L+ordered+changes"};
constexpr styxe::Fid NewsFid = 50;
constexpr uint64 WatchAttribute = uint64{1} << 63;

using styxe::_9P2000L::AttributesMask;
using kasofs::ChangeKind;

struct News {
	ChangeKind	kind;
	uint64		path;  //!< Of the qid
	std::string	name;

	bool operator== (News const& rhs) const { return kind == rhs.kind && path == rhs.path && name == rhs.name; }
};

std::ostream& operator<< (std::ostream& ostr, News const& news) {
	return ostr << static_cast<int>(news.kind) << ' ' << news.path << " '" << news.name << '\'';
}

/// Begin to read news.
styxe::Tag awaitNews(Client& client, uint32 count = 4096) {
	return client.post(styxe::Request::Read{NewsFid, 0, count});
}

std::vector<News> newsOf(styxe::ResponseMessage const& response) {
	auto const* const read = std::get_if<styxe::Response::Read>(&response);
	if (!read) {
		throw std::runtime_error("not news");
	}

	std::vector<News> result;
	auto reader = ByteReader{read->data};
	auto decoder = styxe::Decoder{reader};
	while (reader.remaining() > 0) {
		byte kind{};
		styxe::Qid qid{};
		StringView name;
		if (!(decoder >> kind) || !(decoder >> qid) || !(decoder >> name)) {
			throw std::runtime_error("ill-formed news");
		}
		result.push_back({static_cast<ChangeKind>(kind), qid.path, asString(name)});
	}
	return result;
}

std::vector<News> receiveNews(Client& client) { return newsOf(client.receive()); }

std::vector<News> nextNews(Client& client, uint32 count = 4096) {
	awaitNews(client, count);
	return receiveNews(client);
}

/// Ask for attributes, and to be told of changes.
styxe::_9P2000L::Response::GetAttr askToWatch(Client& client, styxe::Fid fid) {
	auto const response = client.call(styxe::_9P2000L::Request::GetAttr{fid, AttributesMask::GET_BASIC | WatchAttribute});
	return std::get<styxe::_9P2000L::Response::GetAttr>(response);
}

/// Begin to watch the file of a fid. @return Path of its qid.
uint64 watch(Client& client, styxe::Fid fid) {
	auto const attributes = askToWatch(client, fid);
	EXPECT_EQ(AttributesMask::GET_BASIC | WatchAttribute, attributes.valid);
	return attributes.qid.path;
}

/// Open the news as NewsFid.
void openNews(Client& client) {
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, NewsFid, "/changes")));
}

bool isAnswered(Client& client) {
	return is<styxe::_9P2000L::Response::GetAttr>(
				client.call(styxe::_9P2000L::Request::GetAttr{RootFid, AttributesMask::GET_BASIC}));
}

styxe::_9P2000L::Request::SetAttr setMode(styxe::Fid fid, uint32 mode) {
	styxe::_9P2000L::Request::SetAttr setattr{};
	setattr.fid = fid;
	setattr.valid = styxe::_9P2000L::SetAttributesMaks::SET_MODE;
	setattr.mode = mode;
	return setattr;
}


struct TestNews : public TestSession {
	void createFile(Client& client, styxe::Fid fid, StringView name) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, fid)));
		ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
						client.call(styxe::_9P2000L::Request::LCreate{fid, name, LinuxReadWrite, 0644, 0})));
	}

	Client connectForNews(StringView uname = "owner") {
		auto client = connect(uname, ChangesVersion);
		openNews(client);
		return client;
	}

	static bool write(Client& client, styxe::Fid fid, StringView text = "text") {
		return is<styxe::Response::Write>(client.call(styxe::Request::Write{{fid, 0}, text.view()}));
	}
};

}  // anonymous namespace


TEST_F(TestNews, tellsWhatOthersChange) {
	listen();
	auto writer = connect("owner", styxe::_9P2000L::kProtocolVersion);
	createFile(writer, 2, "notes");
	auto client = connectForNews();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "notes")));
	auto const root = watch(client, RootFid);
	auto const notes = watch(client, 3);

	auto const tag = awaitNews(client);
	runServer();
	EXPECT_FALSE(client.hasResponse());

	ASSERT_TRUE(write(writer, 2));
	EXPECT_EQ((std::vector<News>{{ChangeKind::Content, notes, ""}}), receiveNews(client));
	EXPECT_EQ(tag, client.receivedTag());

	awaitNews(client);
	ASSERT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(writer.call(setMode(2, 0600))));
	EXPECT_EQ((std::vector<News>{{ChangeKind::Attributes, notes, ""}}), receiveNews(client));

	awaitNews(client);
	createFile(writer, 4, "new");
	EXPECT_EQ((std::vector<News>{{ChangeKind::Name, root, "new"}}), receiveNews(client));

	// What happens before the next read is kept
	ASSERT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(
					writer.call(styxe::_9P2000L::Request::RenameAt{RootFid, "new", RootFid, "newer"})));
	auto const news = nextNews(client);
	EXPECT_EQ(2U, news.size());
	EXPECT_EQ(1, std::count(news.begin(), news.end(), (News{ChangeKind::Name, root, "new"})));
	EXPECT_EQ(1, std::count(news.begin(), news.end(), (News{ChangeKind::Name, root, "newer"})));
}

TEST_F(TestNews, readsOfNewsAreNotReported) {
	auto metrics = RecordedMetrics{};
	auto server = TestServer{_iocontext, _vfs, getSystemHeapMemoryManager(), {}, nullptr, &metrics};
	listen(server, true);
	auto client = connectForNews();
	askToWatch(client, RootFid);
	awaitNews(client);
	runServer();
	createInVfs("directory");
	EXPECT_FALSE(receiveNews(client).empty());
	runServer();
	EXPECT_EQ(0U, metrics.of("TRead").size());
	EXPECT_EQ(1U, metrics.of("Tgetattr").size());

	server.terminate();
}

TEST_F(TestNews, ownChangesAreNotTold) {
	listen();
	auto client = connectForNews();
	watch(client, RootFid);
	createFile(client, 2, "notes");
	watch(client, 2);
	awaitNews(client);
	EXPECT_TRUE(write(client, 2));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(client.call(setMode(2, 0600))));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::UnlinkAt>(
					client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, "notes", 0})));
	runServer();
	EXPECT_FALSE(client.hasResponse());
}

TEST_F(TestNews, filesThatAreNotWatchedAreNotTold) {
	listen();
	auto writer = connectForNews();
	createFile(writer, 2, "notes");
	auto client = connectForNews();
	watch(writer, 2);  // Another client's interest does not count

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "notes")));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(3, 4)));
	auto const notes = watch(client, 3);
	watch(client, 3);  // Again
	watch(client, 4);
	awaitNews(client);
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{3})));
	ASSERT_TRUE(write(writer, 2));  // The other fid still watches it
	EXPECT_EQ((std::vector<News>{{ChangeKind::Content, notes, ""}}), receiveNews(client));

	awaitNews(client);
	ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{4})));
	ASSERT_TRUE(write(writer, 2));
	runServer();
	EXPECT_FALSE(client.hasResponse());
}

TEST_F(TestNews, sameChangeIsToldOnce) {
	listen();
	auto writer = connect("owner", styxe::_9P2000L::kProtocolVersion);
	createFile(writer, 2, "notes");
	auto client = connectForNews();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "notes")));
	auto const notes = watch(client, 3);
	for (int i = 0; i < 10; ++i) {
		ASSERT_TRUE(write(writer, 2));
	}
	EXPECT_EQ((std::vector<News>{{ChangeKind::Content, notes, ""}}), nextNews(client));

	ASSERT_TRUE(write(writer, 2));  // And again after it was told
	EXPECT_EQ((std::vector<News>{{ChangeKind::Content, notes, ""}}), nextNews(client));
}

TEST_F(TestNews, newsThatDoesNotFitFollows) {
	listen();
	auto writer = connect("owner", styxe::_9P2000L::kProtocolVersion);
	auto client = connectForNews();
	auto const root = watch(client, RootFid);
	createFile(writer, 2, "one");
	createFile(writer, 3, "two");
	createFile(writer, 4, "three");

	EXPECT_EQ((std::vector<News>{{ChangeKind::Name, root, "one"}}), nextNews(client, 20));
	EXPECT_EQ((std::vector<News>{{ChangeKind::Name, root, "two"}}), nextNews(client, 20));
	// A name that can never fit is left out
	EXPECT_EQ((std::vector<News>{{ChangeKind::Name, root, ""}}), nextNews(client, 20));
}

TEST_F(TestNews, tooManyChangesAreEverything) {
	listen();
	auto client = connectForNews();
	watch(client, RootFid);
	auto const create = [this](size_t i) { createInVfs(StringView{("dir" + std::to_string(i)).c_str()}); };
	for (size_t i = 0; i <= impl::ChangeFeed::MaxChanges; ++i) {
		create(i);
	}
	EXPECT_EQ((std::vector<News>{{ChangeKind::Everything, 0, ""}}), nextNews(client));

	awaitNews(client);
	create(impl::ChangeFeed::MaxChanges + 1);  // It goes on after that
	EXPECT_EQ(1U, receiveNews(client).size());
}

TEST_F(TestNews, namesAreToldToThoseWhoMayListThem) {
	ASSERT_TRUE(_vfs.createDirectory(_vfs.rootId(), "secret", Owner, kasofs::FilePermissions{0711}).isOk());
	listen();
	auto writer = connect("owner", styxe::_9P2000L::kProtocolVersion);
	auto client = connectForNews("other");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "secret")));
	auto const secret = watch(client, 3);

	ASSERT_TRUE(is<styxe::Response::Walk>(writer.walk(RootFid, 2, "secret")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
					writer.call(styxe::_9P2000L::Request::LCreate{2, "plan", LinuxReadWrite, 0644, 0})));
	EXPECT_EQ((std::vector<News>{{ChangeKind::Name, secret, ""}}), nextNews(client));
}

TEST_F(TestNews, readThatWaitsHoldsNothingUp) {
	_config.maxRequests = 1;
	listen();
	auto client = connectForNews();
	watch(client, RootFid);
	auto const tag = awaitNews(client);
	for (int i = 0; i < 20; ++i) {
		ASSERT_TRUE(isAnswered(client));
	}
	createInVfs("dir");
	EXPECT_EQ(1U, receiveNews(client).size());
	EXPECT_EQ(tag, client.receivedTag());
}

TEST_F(TestNews, thereIsOneReadAtATime) {
	listen();
	auto client = connectForNews();
	watch(client, RootFid);
	EXPECT_EQ(static_cast<uint32>(GenericError::BUSY), lerror(client.walk(RootFid, 51, "/changes")));
	EXPECT_EQ(static_cast<uint32>(GenericError::INVAL), lerror(client.call(styxe::Request::Read{NewsFid, 0, 15})));
	auto const tag = awaitNews(client);
	EXPECT_EQ(static_cast<uint32>(GenericError::BUSY), lerror(client.call(styxe::Request::Read{NewsFid, 0, 64})));

	createInVfs("dir");  // The first one still waits
	EXPECT_EQ(1U, receiveNews(client).size());
	EXPECT_EQ(tag, client.receivedTag());
}

TEST_F(TestNews, fidOfNewsIsNoFile) {
	listen();
	auto client = connectForNews();
	EXPECT_NE(0U, lerror(client.walk(RootFid, NewsFid)));  // It is in use
	EXPECT_NE(0U, lerror(client.walk(NewsFid, 51)));
	EXPECT_NE(0U, lerror(client.call(styxe::_9P2000L::Request::LOpen{NewsFid, 0})));
	EXPECT_NE(0U, lerror(client.call(styxe::_9P2000L::Request::GetAttr{NewsFid, AttributesMask::GET_BASIC})));
	EXPECT_NE(0U, lerror(client.call(styxe::Request::Write{{NewsFid, 0}, StringView{"text"}.view()})));
	EXPECT_TRUE(isAnswered(client));
}

TEST_F(TestNews, flushEndsTheRead) {
	listen();
	auto client = connectForNews();
	auto const tag = awaitNews(client);
	auto const flush = client.post(styxe::Request::Flush{tag});
	EXPECT_TRUE(receiveNews(client).empty());
	EXPECT_EQ(tag, client.receivedTag());
	EXPECT_TRUE(is<styxe::Response::Flush>(client.receive()));
	EXPECT_EQ(flush, client.receivedTag());

	watch(client, RootFid);
	awaitNews(client);
	createInVfs("dir");
	EXPECT_EQ(1U, receiveNews(client).size());
}

TEST_F(TestNews, clunkEndsTheRead) {
	listen();
	auto client = connectForNews();
	watch(client, RootFid);
	auto const tag = awaitNews(client);
	client.post(styxe::Request::Clunk{NewsFid});
	EXPECT_TRUE(receiveNews(client).empty());
	EXPECT_EQ(tag, client.receivedTag());
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.receive()));

	createInVfs("dir");
	runServer();
	EXPECT_FALSE(client.hasResponse());
	openNews(client);  // Nothing is lost meanwhile
	EXPECT_EQ(1U, nextNews(client).size());
}

TEST_F(TestNews, newSessionDropsTheRead) {
	listen();
	auto client = connectForNews();
	watch(client, RootFid);
	awaitNews(client);
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("owner")));  // This sends a version request first
	createInVfs("dir");
	runServer();
	EXPECT_FALSE(client.hasResponse());

	openNews(client);
	awaitNews(client);
	runServer();
	EXPECT_FALSE(client.hasResponse());  // What was watched before is not any more
}

TEST_F(TestNews, anotherAttachEndsTheRead) {
	listen();
	auto client = connectForNews();
	auto const tag = awaitNews(client);
	auto const attach = client.post(styxe::_9P2000U::Request::Attach{{RootFid, styxe::kNoFID, "owner", {}},
																	 styxe::_9P2000U::kNonUid});
	auto tags = std::set<styxe::Tag>{};
	client.receive();
	tags.insert(client.receivedTag());
	client.receive();
	tags.insert(client.receivedTag());
	EXPECT_EQ((std::set<styxe::Tag>{tag, attach}), tags);
	openNews(client);
}

TEST_F(TestNews, tagOfTheReadIsInUse) {
	listen();
	auto client = connectForNews();
	client.setNextTag(awaitNews(client));
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Clunk{RootFid}));
}

TEST_F(TestNews, clientThatOnlyWaitsForNewsIsIdle) {
	_config.idleTimeout = std::chrono::milliseconds{50};
	listen();
	auto client = connectForNews();
	awaitNews(client);
	EXPECT_TRUE(client.isClosed());
}

TEST_F(TestNews, clientsHaveToAskForIt) {
	listen();
	auto client = connect("owner", "9P2000.L+ordered");
	EXPECT_EQ(static_cast<uint32>(GenericError::NOENT), lerror(client.walk(RootFid, NewsFid, "/changes")));
	EXPECT_EQ(AttributesMask::GET_BASIC, askToWatch(client, RootFid).valid);

	auto other = connect("owner", "9P2000.L+changes");
	EXPECT_EQ(AttributesMask::GET_BASIC, std::get<styxe::_9P2000L::Response::GetAttr>(
				  other.call(styxe::_9P2000L::Request::GetAttr{RootFid, AttributesMask::GET_ALL})).valid);
	watch(other, RootFid);
}

TEST_F(TestNews, newsIsSentBeforeAttributes) {
	listen();
	auto client = connectForNews();
	watch(client, RootFid);
	auto const read = awaitNews(client);
	runServer();
	createInVfs("dir");  // The server had no time to tell it yet
	auto const getattr = client.post(styxe::_9P2000L::Request::GetAttr{RootFid, AttributesMask::GET_BASIC});
	EXPECT_EQ(1U, receiveNews(client).size());
	EXPECT_EQ(read, client.receivedTag());
	EXPECT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(client.receive()));
	EXPECT_EQ(getattr, client.receivedTag());
}

TEST_F(TestSlowDisk, writesAreToldWhenTheyAreDone) {
	listen();
	auto writer = open(styxe::_9P2000L::kProtocolVersion);
	auto client = connect("owner", ChangesVersion);
	openNews(client);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "slow")));
	auto const slow = watch(client, 2);
	watch(client, RootFid);
	awaitNews(client);

	writer.post(styxe::Request::Write{{2, 1}, StringView{"text"}.view()});
	runServer();
	_disk->waitFor(1);
	EXPECT_FALSE(client.hasResponse());
	_disk->release({1});
	EXPECT_EQ((std::vector<News>{{ChangeKind::Content, slow, ""}}), receiveNews(client));
	EXPECT_TRUE(is<styxe::Response::Write>(writer.receive()));

	// A client that is gone has still written
	awaitNews(client);
	writer.post(styxe::Request::Write{{2, 2}, StringView{"text"}.view()});
	runServer();
	_disk->waitFor(2);
	writer.disconnect();
	runServer();
	EXPECT_FALSE(client.hasResponse());
	_disk->release({2});
	EXPECT_EQ((std::vector<News>{{ChangeKind::Content, slow, ""}}), receiveNews(client));

	// The own writes are not told
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, LinuxReadWrite})));
	awaitNews(client);
	_disk->release({3});
	EXPECT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 3}, StringView{"text"}.view()})));
	runServer();
	EXPECT_FALSE(client.hasResponse());
}


//----------------------------------------------------------------------------------------------------------------------
// Authentication
//----------------------------------------------------------------------------------------------------------------------

TEST_F(TestSession, usersWithoutMatchingRuleAreDenied) {
	_allowedUser = "owner";
	listen();

	auto allowed = Client{_iocontext, _socketPath};
	EXPECT_TRUE(is<styxe::Response::Attach>(allowed.attach("owner")));

	auto denied = Client{_iocontext, _socketPath};
	EXPECT_TRUE(isError(denied.attach("other")));

	// An authentication exchange does not help, even for a user that has an account on the host
	EXPECT_TRUE(is<styxe::Response::Auth>(denied.call(styxe::Request::Auth{5, "root", ""})));
	EXPECT_TRUE(isError(denied.call(styxe::Request::Attach{RootFid, 5, "root", ""})));
}

TEST_F(TestSession, exchangeProvesTheUser) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();
	auto client = connectUnattached();

	EXPECT_FALSE(attachWith(client, styxe::kNoFID));  // Not without an exchange

	auto const text = challenge(client, 5);
	EXPECT_EQ("1?", text);
	EXPECT_EQ("", readAll(client, 5));  // It is the client's turn
	EXPECT_FALSE(attachWith(client, 5));  // Not complete yet

	// In pieces, and with offsets that count the bytes of both directions
	EXPECT_TRUE(prove(client, 5, "pass", 2));
	EXPECT_TRUE(prove(client, 5, "word" + text, 6));
	EXPECT_TRUE(attachWith(client, 5));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	createInRoot(client, "mine");  // As the owner of the root

	// The fid stays valid for more trees of the same name, until it is clunked
	EXPECT_TRUE(attachWith(client, 5));
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{5})));
	EXPECT_FALSE(attachWith(client, 5));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));  // The session goes on
}

TEST_F(TestSession, wrongProofEndsTheExchange) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();
	auto client = connectUnattached();

	auto const text = challenge(client, 5);
	EXPECT_FALSE(prove(client, 5, "Password" + text));
	EXPECT_FALSE(prove(client, 5, "password" + text));  // Too late
	EXPECT_EQ("", readAll(client, 5));
	EXPECT_FALSE(attachWith(client, 5));

	// A failed exchange counts once: there are attempts left
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{5})));
	EXPECT_TRUE(prove(client, 5, "password" + challenge(client, 5)) && attachWith(client, 5));
}

TEST_F(TestSession, unknownUserFailsLikeWrongProof) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();

	std::vector<std::string> errors;
	for (auto const uname : {StringView{"owner"}, StringView{"unknown"}}) {
		auto client = connectUnattached();
		auto const text = challenge(client, 5, uname);
		EXPECT_EQ(2U, text.size());
		auto const proof = (uname == "owner" ? "Password" : "password") + text;
		auto const response = client.call(styxe::Request::Write{{5, 0}, wrapMemory(proof.data(), proof.size())});
		ASSERT_TRUE(isError(response));
		errors.push_back(asString(std::get<styxe::Response::Error>(response).ename));
	}
	EXPECT_EQ(errors[0], errors[1]);
}

TEST_F(TestSession, recordedProofIsOfNoUse) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();
	auto client = connectUnattached();
	auto const recorded = "password" + challenge(client, 5);
	ASSERT_TRUE(prove(client, 5, recorded));
	ASSERT_TRUE(attachWith(client, 5));

	auto thief = connectUnattached();
	EXPECT_FALSE(attachWith(thief, 5));  // An exchange belongs to its session
	challenge(thief, 5);
	EXPECT_FALSE(prove(thief, 5, recorded));
	EXPECT_FALSE(attachWith(thief, 5));
}

TEST_F(TestSession, exchangeIsForTheNamesGiven) {
	createInVfs("tree");
	_strategy = std::make_unique<ChallengeUsers>();
	_config.maxAuthFailures = 0;
	listen();
	auto client = connectUnattached();
	ASSERT_TRUE(prove(client, 5, "password" + challenge(client, 5, "owner", "tree")));

	EXPECT_FALSE(attachWith(client, 5, "other", "tree"));
	EXPECT_FALSE(attachWith(client, 5, "owner", ""));
	EXPECT_FALSE(attachWith(client, 5, "owner", "*"));
	EXPECT_TRUE(attachWith(client, 5, "owner", "tree"));

	// Names come from the client: "*" is not a wildcard, or it would authenticate anyone by the rule for "*"
	challenge(client, 6, "*", "*");
	EXPECT_FALSE(attachWith(client, 6, "owner", ""));
}

TEST_F(TestSession, newSessionEndsExchanges) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();
	auto client = connectUnattached();
	ASSERT_TRUE(prove(client, 5, "password" + challenge(client, 5)));
	client.negotiate(styxe::kProtocolVersion);
	EXPECT_FALSE(attachWith(client, 5));
}

TEST_F(TestSession, attachedSessionCanAuthenticateAgain) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();
	auto client = connectUnattached();
	ASSERT_TRUE(prove(client, 5, "password" + challenge(client, 5)));
	ASSERT_TRUE(attachWith(client, 5));

	auto const text = challenge(client, 6);
	EXPECT_EQ("2?", text);
	EXPECT_TRUE(isError(client.call(styxe::Request::Auth{6, "owner", ""})));  // The fid is in use
	EXPECT_TRUE(isError(client.walk(RootFid, 6)));
	EXPECT_TRUE(prove(client, 6, "password" + text));
	EXPECT_TRUE(attachWith(client, 6));
}

TEST_F(TestSession, anotherAttachReplacesTheUser) {
	listen();
	auto client = connect();
	createInRoot(client, "mine");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "mine")));

	// No fid that the first user got is left for the second
	constexpr styxe::Fid otherRoot = 9;
	ASSERT_TRUE(is<styxe::Response::Attach>(
					client.call(styxe::Request::Attach{otherRoot, styxe::kNoFID, "stranger", ""})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Stat{2})));
	EXPECT_TRUE(isError(client.call(styxe::Request::Stat{RootFid})));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(otherRoot, 2, "mine")));
	EXPECT_TRUE(isError(client.call(styxe::Request::Remove{2})));
}

TEST_F(TestSession, repeatedFailuresCloseTheConnection) {
	_strategy = std::make_unique<ChallengeUsers>();
	_config.maxAuthFailures = 2;
	listen();

	auto client = connectUnattached();
	EXPECT_FALSE(prove(client, 5, "Password" + challenge(client, 5)));
	client.negotiate(styxe::kProtocolVersion);  // A new session does not start the count over
	EXPECT_FALSE(prove(client, 5, "Password" + challenge(client, 5)));
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Auth{6, "owner", ""}));

	// Not even an exchange that was completed before helps
	auto second = connectUnattached();
	ASSERT_TRUE(prove(second, 5, "password" + challenge(second, 5)));
	EXPECT_FALSE(attachWith(second, styxe::kNoFID));
	EXPECT_FALSE(attachWith(second, 77));
	EXPECT_TRUE(second.isClosedBy(styxe::Request::Attach{RootFid, 5, "owner", ""}));
}

TEST_F(TestSession, clientsAreToldIfNothingCanBeDecidedNow) {
	/// Can not tell at first who a client is.
	struct BusyUsers final : public Auth::Strategy {
		apsio::Result<kasofs::User> authenticate(Auth::Claim const&) override {
			calls += 1;
			if (calls <= 5) {
				return makeError(GenericError::AGAIN, "auth");
			}
			return Ok(Owner);
		}

		int calls{0};
	};
	_strategy = std::make_unique<BusyUsers>();
	_config.maxAuthFailures = 2;
	listen();

	auto client = Client{_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion};
	client.negotiate(styxe::_9P2000L::kProtocolVersion);
	for (int i = 0; i < 5; ++i) {  // They do not count as failures
		auto const response = client.call(styxe::_9P2000U::Request::Attach{{RootFid, styxe::kNoFID, "owner", ""},
																		   styxe::_9P2000U::kNonUid});
		ASSERT_TRUE(is<styxe::_9P2000L::Response::LError>(response));
		EXPECT_EQ(static_cast<uint32>(GenericError::AGAIN), std::get<styxe::_9P2000L::Response::LError>(response).ecode);
	}
	EXPECT_TRUE(is<styxe::Response::Attach>(
			client.call(styxe::_9P2000U::Request::Attach{{RootFid, styxe::kNoFID, "owner", ""},
														 styxe::_9P2000U::kNonUid})));
}

TEST_F(TestSession, exchangesAreLimited) {
	_strategy = std::make_unique<ChallengeUsers>();
	_config.maxExchanges = 2;
	_config.maxExchangeSize = 8;
	listen();
	auto client = connectUnattached();

	challenge(client, 5);
	challenge(client, 6);
	EXPECT_TRUE(isError(client.call(styxe::Request::Auth{7, "owner", ""})));
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{5})));
	challenge(client, 7);

	// Two bytes were read, so six are left
	EXPECT_TRUE(prove(client, 7, "passwo"));
	EXPECT_FALSE(prove(client, 7, "r"));
	EXPECT_FALSE(prove(client, 6, "password6?"));
}

TEST_F(TestSession, clientsMustAttachInTime) {
	_strategy = std::make_unique<ChallengeUsers>();
	_config.authTimeout = std::chrono::milliseconds{100};
	listen();

	// However busy a client is
	auto busy = connectUnattached();
	auto const giveUpAt = std::chrono::steady_clock::now() + std::chrono::seconds{5};
	auto isClosed = false;
	while (!isClosed && std::chrono::steady_clock::now() < giveUpAt) {
		try {
			busy.negotiate(styxe::kProtocolVersion);
		} catch (std::exception const&) {
			isClosed = true;
		}
	}
	EXPECT_TRUE(isClosed);

	// An exchange has to be completed in time too, but stays valid after that
	auto client = connectUnattached();
	ASSERT_TRUE(prove(client, 5, "password" + challenge(client, 5)));
	ASSERT_TRUE(attachWith(client, 5));
	auto const text = challenge(client, 6);
	_iocontext.run_for(std::chrono::milliseconds{200});
	EXPECT_FALSE(prove(client, 6, "password" + text));
	EXPECT_TRUE(attachWith(client, 5));
}

TEST_F(TestSession, onlyExchangesCanBeClunkedBeforeAttach) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();
	auto client = connectUnattached();
	challenge(client, 5);
	EXPECT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{5})));
	EXPECT_TRUE(client.isClosedBy(styxe::Request::Clunk{5}));
}

TEST_F(TestSession, exchangeWorksInOtherDialects) {
	_strategy = std::make_unique<ChallengeUsers>();
	listen();
	auto client = Client{_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion};
	client.negotiate(styxe::_9P2000L::kProtocolVersion);

	ASSERT_TRUE(is<styxe::Response::Auth>(
					client.call(styxe::_9P2000U::Request::Auth{{5, "owner", ""}, styxe::_9P2000U::kNonUid})));
	auto const text = readAll(client, 5);
	EXPECT_TRUE(prove(client, 5, "password" + text));

	// The uid is a part of what is proven
	EXPECT_FALSE(is<styxe::Response::Attach>(
					 client.call(styxe::_9P2000U::Request::Attach{{RootFid, 5, "owner", ""}, 1})));
	EXPECT_TRUE(is<styxe::Response::Attach>(
					client.call(styxe::_9P2000U::Request::Attach{{RootFid, 5, "owner", ""}, styxe::_9P2000U::kNonUid})));
}

TEST_F(TestSession, peerCredentialsAreThoseOfTheClient) {
	auto const account = currentUser();
	if (!account || account->ids.uid == 0) {
		GTEST_SKIP() << "needs to run as a user with an account who is not root";
	}
	auto const& name = account->name;
	auto const uid = account->ids.uid;

	_strategy = std::make_unique<Auth::PeerCredentials>(Auth::PeerCredentials::Root::Anyone);
	listen();
	EXPECT_TRUE(is<styxe::Response::Attach>(Client{_iocontext, _socketPath}.attach(StringView{name.c_str()})));
	EXPECT_TRUE(isError(Client{_iocontext, _socketPath}.attach("root")));
	EXPECT_TRUE(isError(Client{_iocontext, _socketPath}.attach("")));

	auto client = Client{_iocontext, _socketPath, styxe::_9P2000U::kProtocolVersion};
	client.negotiate(styxe::_9P2000U::kProtocolVersion);
	auto const attachAs = [&](uint32 id) {
		return is<styxe::Response::Attach>(client.call(
					styxe::_9P2000U::Request::Attach{{RootFid, styxe::kNoFID, StringView{name.c_str()}, ""}, id}));
	};
	EXPECT_FALSE(attachAs(0));
	EXPECT_TRUE(attachAs(uid));
}

TEST_F(TestSession, networkPeersHaveNoCredentials) {
	auto acceptor = asio::ip::tcp::acceptor{_iocontext, {asio::ip::address_v4::loopback(), 0}};
	auto client = asio::ip::tcp::socket{_iocontext};
	client.connect(acceptor.local_endpoint());
	auto accepted = acceptor.accept();
	EXPECT_TRUE(impl::localPeerOf(accepted.native_handle()).user.isNone());
}


#if defined(__linux__)

//----------------------------------------------------------------------------------------------------------------------
// Files on a disk: a tree of kasofs::HostFS, mounted as "disk"
//----------------------------------------------------------------------------------------------------------------------

namespace {

namespace fs = std::filesystem;

/// The user who runs the tests: HostFS serves nobody else.
struct CurrentUser final : public Auth::Strategy {
	apsio::Result<kasofs::User> authenticate(Auth::Claim const&) override {
		return Ok(kasofs::User{getuid(), getgid()});
	}
};


struct TestDiskSession : public TestSession {
	using TestSession::TestSession;

	void SetUp() override {
		auto maybeDriver = kasofs::HostFS::make(StringView{_disk.c_str()});
		ASSERT_TRUE(maybeDriver.isOk());
		auto const maybeId = _vfs.registerFilesystem(wrapDriver(maybeDriver.moveResult()));
		ASSERT_TRUE(maybeId.isOk());
		ASSERT_TRUE(_vfs.mount(_vfs.rootId(), "disk", *maybeId).isOk());

		_strategy = std::make_unique<CurrentUser>();
		listen(false);
	}

	/// Get the driver to mount.
	virtual std::unique_ptr<kasofs::Filesystem>
	wrapDriver(std::unique_ptr<kasofs::HostFS>&& host) { return mv(host); }

	/// A client whose root is the disk.
	Client connectToDisk(StringView version = styxe::_9P2000L::kProtocolVersion) {
		auto client = Client{_iocontext, _socketPath, version};
		if (!is<styxe::Response::Attach>(client.attach("me", "/disk"))) {
			throw std::runtime_error("attach");
		}
		return client;
	}

	void put(char const* name, std::string const& content) const { std::ofstream{_disk / name} << content; }

	std::string get(char const* name) const {
		std::ostringstream content;
		content << std::ifstream{_disk / name}.rdbuf();
		return content.str();
	}

	static styxe::_9P2000L::Response::GetAttr attributesOf(Client& client, styxe::Fid fid) {
		auto response = client.call(styxe::_9P2000L::Request::GetAttr{fid, styxe::_9P2000L::AttributesMask::GET_ALL});
		return std::get<styxe::_9P2000L::Response::GetAttr>(response);
	}

	static fs::path makeDirectory(fs::path path) {
		fs::create_directory(path);
		return path;
	}

	fs::path _disk{makeDirectory(_directory.file("disk"))};
};

}  // anonymous namespace


TEST_F(TestDiskSession, wstatTellsTheOldName) {
	auto const names =
		std::vector<std::pair<std::string, std::string>>{{"old-1", "new-1"},
														 {"ab", "a name that is longer"},
														 {"another name that is long", "b"},
														 {"a long name, the first", "a long name, the second"}};
	for (auto const& [oldName, newName] : names) {
		put(oldName.c_str(), "");
	}
	auto watcher = connectToDisk(ChangesVersion);
	openNews(watcher);
	auto const root	  = watch(watcher, RootFid);
	auto	   client = connectToDisk(styxe::kProtocolVersion);
	for (auto const& [oldName, newName] : names) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, StringView{oldName.c_str()})));
		auto stat = dontTouch();
		stat.name = StringView{newName.c_str()};
		ASSERT_TRUE(is<styxe::Response::WStat>(client.call(wstat(2, stat))));
		EXPECT_EQ((std::vector<News>{{ChangeKind::Name, root, oldName}, {ChangeKind::Name, root, newName}}),
				  nextNews(watcher));
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
	}
}

namespace {

/// Clients that ask what they have made on a connection that they have lost, see docs/lost-answers.md.
struct TestLostAnswers : public TestDiskSession {
	static constexpr StringLiteral Version{"9P2000.L+ordered+creations"};
	static constexpr styxe::Fid	   File = 2;
	static constexpr styxe::Fid	   Found = 3;

	static std::string idOf(char digit) { return std::string(32, digit); }

	static bool walks(Client& client, styxe::Fid from, styxe::Fid to, std::string const& name) {
		auto const response = client.walk(from, to, StringView{name.data(), static_cast<uint32>(name.size())});
		return is<styxe::Response::Walk>(response);
	}

	static uint32 errorOf(Client& client, std::string const& name, styxe::Fid to = Found) {
		return lerror(client.walk(RootFid, to, StringView{name.data(), static_cast<uint32>(name.size())}));
	}

	/// A client whose connection has a name.
	Client connectAs(char digit) {
		auto client = connectToDisk(Version);
		EXPECT_TRUE(walks(client, RootFid, RootFid, "/connection/" + idOf(digit)));
		return client;
	}

	static bool makes(Client& client, StringView name) {
		return is<styxe::_9P2000L::Response::MkDir>(
				client.call(styxe::_9P2000L::Request::MkDir{RootFid, name, 0777, 0}));
	}

	static bool createsFile(Client& client, StringView name) {
		return is<styxe::Response::Walk>(client.call(styxe::Request::Walk{{RootFid, File}, {}}))
				&& is<styxe::_9P2000L::Response::LCreate>(
						client.call(styxe::_9P2000L::Request::LCreate{File, name, 2, 0666, 0}));
	}

	static std::string question(char digit, int number, std::string const& name) {
		return "/made/" + idOf(digit) + "/" + std::to_string(number) + "/" + name;
	}

	static constexpr auto NotFound = static_cast<uint32>(GenericError::NOENT);
	static constexpr auto Invalid = static_cast<uint32>(GenericError::INVAL);
};

}  // namespace

TEST_F(TestLostAnswers, clientLearnsWhichRequestHasMadeAFile) {
	{
		auto client = connectAs('a');
		ASSERT_TRUE(createsFile(client, "file"));
		ASSERT_FALSE(makes(client, "file"));  // It counts, although it makes nothing
		ASSERT_TRUE(makes(client, "directory"));
		ASSERT_TRUE(is<styxe::_9P2000L::Response::Symlink>(
				client.call(styxe::_9P2000L::Request::Symlink{RootFid, "link", "target", 0})));
	}
	auto client = connectAs('b');
	EXPECT_TRUE(walks(client, RootFid, 10, question('a', 1, "file")));
	EXPECT_TRUE(walks(client, RootFid, 11, question('a', 3, "directory")));
	EXPECT_TRUE(walks(client, RootFid, 12, question('a', 4, "link")));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 13, "directory")));
	EXPECT_EQ(attributesOf(client, 13).qid.path, attributesOf(client, 11).qid.path);

	EXPECT_EQ(NotFound, errorOf(client, question('a', 2, "file"))) << "another request";
	EXPECT_EQ(NotFound, errorOf(client, question('a', 1, "directory"))) << "another file";
	EXPECT_EQ(NotFound, errorOf(client, question('a', 5, "file")));
	EXPECT_EQ(NotFound, errorOf(client, question('b', 1, "file"))) << "another connection";
	EXPECT_EQ(NotFound, errorOf(client, question('c', 1, "file")));
}

TEST_F(TestLostAnswers, clientCanAskBeforeTheServerNoticesThatItHasGone) {
	auto lost = connectAs('a');
	ASSERT_TRUE(makes(lost, "directory"));
	auto client = connectAs('b');
	EXPECT_TRUE(walks(client, RootFid, Found, question('a', 1, "directory")));
}

TEST_F(TestLostAnswers, fileOfSomebodyElseIsNeverTakenForOnesOwn) {
	for (auto const isConnected : {true, false}) {
		auto lost = std::optional<Client>{connectAs(isConnected ? 'a' : 'b')};
		ASSERT_TRUE(createsFile(*lost, "lock"));
		if (!isConnected) {
			lost.reset();
			runServer();
		}
		// The disk may give the new file the inode number of the old one, once nobody holds that
		for (int i = 0; i < 20; ++i) {
			fs::remove(_disk / "lock");
			put("lock", "of somebody else");
		}
		auto client = connectToDisk(Version);
		EXPECT_EQ(NotFound, errorOf(client, question(isConnected ? 'a' : 'b', 1, "lock")));
		fs::remove(_disk / "lock");
	}
}

TEST_F(TestLostAnswers, earlierConnectionEndsBeforeTheNewOneBegins) {
	auto lost = connectAs('a');
	ASSERT_TRUE(makes(lost, "directory"));
	auto	   client = connectToDisk(Version);
	auto const name = "/connection/" + idOf('b') + "/" + idOf('a');
	auto	   refusals = 0;
	while (true) {
		auto const response = client.walk(RootFid, RootFid, StringView{name.c_str()});
		if (is<styxe::Response::Walk>(response)) {
			break;
		}
		ASSERT_EQ(static_cast<uint32>(GenericError::BUSY), lerror(response));
		ASSERT_LT(++refusals, 1000);
	}
	EXPECT_GT(refusals, 0) << "it was still there";
	EXPECT_ANY_THROW(lost.walk(RootFid, 9, "directory"));
	EXPECT_TRUE(walks(client, RootFid, Found, question('a', 1, "directory")));

	// One that is not known, such as after a restart, can not do anything either
	auto another = connectToDisk(Version);
	EXPECT_TRUE(walks(another, RootFid, RootFid, "/connection/" + idOf('c') + "/" + idOf('d')));
}

TEST_F(TestLostAnswers, onlyTheLastFilesAreKnown) {
	{
		auto client = connectAs('a');
		for (int i = 0; i <= 64; ++i) {
			auto const name = "d" + std::to_string(i);
			ASSERT_TRUE(makes(client, StringView{name.c_str()}));
		}
	}
	auto client = connectToDisk(Version);
	EXPECT_EQ(NotFound, errorOf(client, question('a', 1, "d0")));
	EXPECT_TRUE(walks(client, RootFid, 10, question('a', 2, "d1")));
	EXPECT_TRUE(walks(client, RootFid, 11, question('a', 65, "d64")));
}

TEST_F(TestLostAnswers, namesOfConnections) {
	auto client = connectAs('a');
	auto other	= connectToDisk(Version);
	auto const refused = [&](Client& asking, std::string const& name, styxe::Fid to = RootFid) {
		return errorOf(asking, name, to);
	};
	EXPECT_EQ(Invalid, refused(client, "/connection/" + idOf('b')));
	EXPECT_EQ(Invalid, refused(other, "/connection/" + idOf('b') + "/"));
	EXPECT_EQ(Invalid, refused(other, "/connection/" + idOf('b') + "/" + idOf('b')));
	EXPECT_EQ(static_cast<uint32>(GenericError::EXIST), refused(other, "/connection/" + idOf('a')));
	EXPECT_EQ(Invalid, refused(other, "/connection/" + idOf('b'), Found));
	EXPECT_EQ(Invalid, refused(other, "/connection/" + idOf('B')));
	EXPECT_EQ(Invalid, refused(other, "/connection/" + idOf('b') + "b"));
	EXPECT_EQ(Invalid, refused(other, "/connection/"));

	for (auto const& bad : {std::string{"/made/"}, "/made/" + idOf('a'), "/made/" + idOf('a') + "/",
							"/made/" + idOf('a') + "/1", "/made/" + idOf('a') + "/1/", "/made/" + idOf('a') + "//x",
							"/made/" + idOf('a') + "/x/x", "/made/" + idOf('A') + "/1/x", question('a', 1, ".."),
							question('a', 1, "a/b"), "/made/" + idOf('a') + "/12345678901234567890/x"}) {
		EXPECT_EQ(Invalid, errorOf(other, bad)) << bad;
	}

	// Without the promise, these are names like others, which no file can have
	auto plain = connectToDisk();
	EXPECT_EQ(Invalid, refused(plain, "/connection/" + idOf('c'), Found));
	ASSERT_TRUE(makes(client, "d"));
	EXPECT_EQ(Invalid, refused(plain, question('a', 1, "d"), Found));
}

TEST_F(TestDiskSession, attributesOfRemovedFileThatIsOpen) {
	auto	   client	  = connectToDisk();
	auto	   other	  = connectToDisk();
	auto const attributes = [](Client& from, styxe::Fid fid) {
		return from.call(styxe::_9P2000L::Request::GetAttr{fid, styxe::_9P2000L::AttributesMask::GET_ALL});
	};
	for (auto const isReplaced : {false, true}) {
		put("notes", "hello");
		put("new", "newer");
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(2, 3)));
		ASSERT_TRUE(is<styxe::Response::Walk>(other.walk(RootFid, 2, "notes")));
		ASSERT_TRUE(
			is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{3, LinuxReadWrite})));
		if (isReplaced) {
			ASSERT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(
				client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "new", RootFid, "notes"})));
		} else {
			ASSERT_TRUE(is<styxe::_9P2000L::Response::UnlinkAt>(
				client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, "notes", 0})));
		}

		// Linux asks with the fid that is not open
		auto const attr = attributes(client, 2);
		ASSERT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(attr));
		EXPECT_EQ(0U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).nlink);
		EXPECT_EQ(5U, std::get<styxe::_9P2000L::Response::GetAttr>(attr).size);
		styxe::_9P2000L::Request::SetAttr change{};
		change.fid	 = 2;
		change.valid = styxe::_9P2000L::SetAttributesMaks::SET_MODE;
		change.mode	 = 0600;
		EXPECT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(client.call(change)));
		EXPECT_EQ(0100600U, attributesOf(client, 3).mode);

		// It is gone for those who do not have it open, and for all when it is closed
		EXPECT_NE(0U, lerror(attributes(other, 2)));
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{3})));
		EXPECT_NE(0U, lerror(attributes(client, 2)));
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{2})));
		ASSERT_TRUE(is<styxe::Response::Clunk>(other.call(styxe::Request::Clunk{2})));
	}
}

TEST_F(TestDiskSession, linuxFilesAreThoseOfTheDisk) {
	put("notes", "hello");
	auto client = connectToDisk();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, LinuxReadWrite})));
	EXPECT_EQ("hello", readAll(client, 2));
	ASSERT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{2, 5}, StringView{" you"}.view()})));
	EXPECT_EQ("hello you", get("notes"));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.call(styxe::_9P2000L::Request::FSync{2})));

	put("notes", "by others");
	EXPECT_EQ("by others", readAll(client, 2));

	// Created without write permission, as git does it, and still written
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LCreate>(
					client.call(styxe::_9P2000L::Request::LCreate{3, "object", LinuxReadWrite, 0444, 0})));
	EXPECT_TRUE(is<styxe::Response::Write>(client.call(styxe::Request::Write{{3, 0}, StringView{"data"}.view()})));
	EXPECT_EQ("data", get("object"));
	EXPECT_EQ(0100444U, attributesOf(client, 3).mode);

	styxe::_9P2000L::Request::SetAttr setattr{};
	setattr.fid = 3;
	setattr.valid = styxe::_9P2000L::SetAttributesMaks::SET_MTIME | styxe::_9P2000L::SetAttributesMaks::SET_MTIME_SET;
	setattr.mtime_sec = 1000000000;
	setattr.mtime_nsec = 987654321;
	ASSERT_TRUE(is<styxe::_9P2000L::Response::SetAttr>(client.call(setattr)));
	EXPECT_EQ(1000000000U, attributesOf(client, 3).mtime_sec);
	EXPECT_EQ(987654321U, attributesOf(client, 3).mtime_nsec);

	auto const stats = client.call(styxe::_9P2000L::Request::StatFS{RootFid});
	EXPECT_LT(0U, std::get<styxe::_9P2000L::Response::StatFS>(stats).blocks);
}

/// Reads that are large enough for the server not to copy the data. The parameter tells whether another thread sends.
struct TestLargeReads : public TestDiskSession, public ::testing::WithParamInterface<bool> {
	TestLargeReads() : TestDiskSession{GetParam()} {}

	static constexpr styxe::size_type LargeMessageSize = 1024 * 1024;
	static constexpr uint32 MaxCount = LargeMessageSize - 11;

	/// Content that is different everywhere, and in every file.
	static std::string pattern(size_t size, uint32 seed) {
		auto text = std::string(size, '\0');
		for (auto& c : text) {
			seed = static_cast<uint32>(uint64{seed} * 1664525U + 1013904223U);  // Modulo 2^32
			c = static_cast<char>(seed >> 24);
		}
		return text;
	}

	/// A client that has opened a file of the disk as fid 2.
	std::unique_ptr<Client> openFile(StringView name) {
		auto client = std::make_unique<Client>(_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion,
											   LargeMessageSize);
		if (!is<styxe::Response::Attach>(client->attach("me", "/disk", LargeMessageSize)) ||
			!is<styxe::Response::Walk>(client->walk(RootFid, 2, name)) ||
			!is<styxe::_9P2000L::Response::LOpen>(client->call(styxe::_9P2000L::Request::LOpen{2, 0}))) {
			throw std::runtime_error("open");
		}
		return client;
	}

	static std::string dataOf(styxe::ResponseMessage const& response) {
		auto const data = std::get<styxe::Response::Read>(response).data;
		return {static_cast<char const*>(data.dataAddress()), data.size()};
	}
};


TEST_P(TestLargeReads, haveTheContentOfTheFile) {
	auto const content = pattern(3 * 1024 * 1024 + 123, 1);
	put("big", content);
	auto client = openFile("big");

	for (auto const count : {uint32{100}, uint32{128 * 1024 - 1}, uint32{128 * 1024}, uint32{200000}, MaxCount}) {
		// Pages that are used in part leave less space in a pipe than the largest reply needs
		for (auto const offset : {uint64{0}, uint64{4096}, uint64{4095}, uint64{1234567}, uint64{content.size() - 1000},
								  uint64{content.size()}, uint64{content.size() + 1}}) {
			auto const read = dataOf(client->call(styxe::Request::Read{2, offset, count}));
			auto const expected = offset < content.size() ? content.substr(offset, count) : std::string{};
			ASSERT_EQ(expected.size(), read.size()) << offset << ' ' << count;
			ASSERT_TRUE(expected == read) << offset << ' ' << count;
		}
	}
#if defined(__linux__)
	EXPECT_LT(0U, server().pipes().idleCount());  // They were used
#endif
}

TEST_P(TestLargeReads, smallFilesNeedNoPipe) {
	auto const content = pattern(4096, 7);
	put("small", content);
	auto client = openFile("small");
	EXPECT_TRUE(content == dataOf(client->call(styxe::Request::Read{2, 0, MaxCount})));
	EXPECT_EQ(0U, server().pipes().idleCount());

	put("small", pattern(1024 * 1024, 8));  // It has grown since it was opened
	EXPECT_TRUE(pattern(1024 * 1024, 8).substr(0, MaxCount) == dataOf(client->call(styxe::Request::Read{2, 0, MaxCount})));
}

TEST_P(TestLargeReads, filesCanHaveMoreThanTheirSize) {
	auto maybeDriver = kasofs::HostFS::make("/proc/self");
	ASSERT_TRUE(maybeDriver.isOk());
	auto const maybeId = _vfs.registerFilesystem(maybeDriver.moveResult());
	ASSERT_TRUE(maybeId.isOk());
	ASSERT_TRUE(_vfs.mount(_vfs.rootId(), "process", *maybeId).isOk());

	auto client = Client{_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion, LargeMessageSize};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("me", "/process", LargeMessageSize)));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "status")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, 0})));
	EXPECT_EQ(0U, attributesOf(client, 2).size);
	EXPECT_EQ(0U, dataOf(client.call(styxe::Request::Read{2, 0, MaxCount})).find("Name:"));
}

TEST_P(TestLargeReads, requestsArriveTogether) {
	auto const content = pattern(1024 * 1024, 9);
	put("big", content);
	auto client = openFile("big");
	ASSERT_TRUE(is<styxe::Response::Walk>(client->walk(RootFid, 3, "big")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client->call(styxe::_9P2000L::Request::LOpen{3, 1})));

	// Their parts begin and end anywhere in what the server receives at once
	std::map<styxe::Tag, size_t> reads;
	for (size_t i = 0; i < 150; ++i) {
		reads[client->post(styxe::Request::Read{2, i * 100, 50})] = i * 100;
		if (i % 25 == 0) {
			auto const size = 1000 + i * 15;
			client->post(styxe::Request::Write{{3, 100000 + i}, wrapMemory(content.data() + 100000 + i, size)});
		}
	}
	runServer();

	size_t writes = 0;
	while (!reads.empty() || writes < 6) {
		auto const response = client->receive();
		if (is<styxe::Response::Write>(response)) {
			++writes;
			continue;
		}
		auto const found = reads.find(client->receivedTag());
		ASSERT_NE(reads.end(), found);
		ASSERT_EQ(content.substr(found->second, 50), dataOf(response));
		reads.erase(found);
	}
	EXPECT_TRUE(content.substr(0, MaxCount) == dataOf(client->call(styxe::Request::Read{2, 0, MaxCount})));
}

TEST_P(TestLargeReads, manyAtOnceForASlowClient) {
	constexpr size_t NRequests = 24;  // More than the server works on at once
	constexpr uint32 Count = 300000;
	auto const content = pattern(NRequests * Count, 2);
	put("big", content);
	auto client = openFile("big");

	std::map<styxe::Tag, size_t> offsets;
	for (size_t i = 0; i < NRequests; ++i) {
		offsets[client->post(styxe::Request::Read{2, i * Count, Count})] = i * Count;
		if (i % 3 == 0) {
			offsets[client->post(styxe::Request::Read{2, i * Count, 10})] = i * Count;  // One that is copied
		}
	}
	runServer();

	while (!offsets.empty()) {
		auto const read = dataOf(client->receive());
		auto const found = offsets.find(client->receivedTag());
		ASSERT_NE(offsets.end(), found);
		ASSERT_FALSE(read.empty());
		ASSERT_TRUE(content.compare(found->second, read.size(), read) == 0) << found->second;
		offsets.erase(found);
	}
}

TEST_P(TestLargeReads, nothingIsLeftForOthersWhenAClientIsGone) {
	auto const secret = std::string(4 * 1024 * 1024, 'S');
	auto const content = pattern(4 * 1024 * 1024, 3);
	put("secret", secret);
	put("other", content);

	for (int i = 0; i < 3; ++i) {
		auto gone = openFile("secret");
		for (uint64 n = 0; n < 4; ++n) {
			gone->post(styxe::Request::Read{2, n * 1024 * 1024, MaxCount});
		}
		gone->receive();  // The server is sending others now, which do not fit into the buffers of the socket
		gone->disconnect();  // If the server got a signal for writing now, this process would end
		for (int n = 0; n < 50; ++n) {
			_iocontext.run_one_for(std::chrono::milliseconds{1});
		}

		auto client = openFile("other");
		for (uint64 n = 0; n < 4; ++n) {
			client->post(styxe::Request::Read{2, n * 1024 * 1024, MaxCount});
		}
		for (int n = 0; n < 4; ++n) {
			auto const read = dataOf(client->receive());
			ASSERT_NE(std::string::npos, content.find(read.substr(0, 64)));
			ASSERT_EQ(0, content.compare(content.find(read.substr(0, 64)), read.size(), read));
		}
	}
}

TEST_P(TestLargeReads, withoutAPipeDataIsCopied) {
	auto const content = pattern(1024 * 1024, 4);
	put("big", content);
	std::vector<impl::PipedData> all;
	while (auto pipe = server().pipes().take()) {
		all.push_back(mv(*pipe));
	}
	EXPECT_GE(impl::PipePool::MaxPipes, all.size());

	auto client = openFile("big");
	EXPECT_TRUE(content.substr(0, MaxCount) == dataOf(client->call(styxe::Request::Read{2, 0, MaxCount})));
	EXPECT_EQ(0U, server().pipes().idleCount());

	auto const count = all.size();
	all.clear();
	EXPECT_EQ(count, server().pipes().idleCount());
}

TEST_P(TestLargeReads, largeCopiesAreNotMadeByTheServersThread) {
	auto const disk = std::make_shared<SlowFs::Disk>();
	auto const maybeFs = _vfs.registerFilesystem<CachedFs>(disk);
	ASSERT_TRUE(maybeFs.isOk());
	ASSERT_TRUE(_vfs.mknode(_vfs.rootId(), "cached", *maybeFs, 0, Owner, kasofs::FilePermissions{0666}).isOk());
	std::vector<impl::PipedData> all;
	while (auto pipe = server().pipes().take()) {
		all.push_back(mv(*pipe));
	}

	auto client = Client{_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion, LargeMessageSize};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("me", "/", LargeMessageSize)));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "cached")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, 0})));

	disk->release({1});
	EXPECT_TRUE(std::string(MaxCount, '1') == dataOf(client.call(styxe::Request::Read{2, 1, MaxCount})));

	// To hand these over would take longer than to read them, also if the client asks for more than there is
	EXPECT_EQ(std::string(100, 'S'), dataOf(client.call(styxe::Request::Read{2, 1, 100})));
	EXPECT_EQ(std::string(7, 'S'), dataOf(client.call(styxe::Request::Read{2, CachedFs::FileSize - 7, MaxCount})));
	EXPECT_EQ("", dataOf(client.call(styxe::Request::Read{2, CachedFs::FileSize, MaxCount})));
}

TEST_P(TestLargeReads, aPipeWithDataIsNotUsedAgain) {
	auto pipe = server().pipes().take();
	if (!pipe) {
		GTEST_SKIP() << "Not supported by this system";
	}
	ASSERT_EQ(1, ::write(pipe->input(), "x", 1));
	pipe->size = 1;
	pipe.reset();
	EXPECT_EQ(0U, server().pipes().idleCount());

	pipe = server().pipes().take();
	ASSERT_TRUE(pipe.has_value());
	pipe->isBroken = true;
	pipe.reset();
	EXPECT_EQ(0U, server().pipes().idleCount());
}

INSTANTIATE_TEST_SUITE_P(ByServer, TestLargeReads, ::testing::Values(false));
INSTANTIATE_TEST_SUITE_P(ByThread, TestLargeReads, ::testing::Values(true));


#if defined(__linux__)

/// The only thread that sends does nothing until it is told to.
struct TestSendThread : public TestLargeReads {
	void SetUp() override {
		TestLargeReads::SetUp();
		_sendThread->execute(_blocker);
	}

	void TearDown() override {
		goOn();
		TestLargeReads::TearDown();
	}

	void goOn() {
		if (!_goesOn) {
			_goesOn = true;
			_blocker.mayGoOn.set_value();
		}
	}

	/// Let the server work until it has given a response to the thread.
	void requestLarge(Client& client) {
		client.post(styxe::Request::Read{2, 0, MaxCount});
		_iocontext.run_for(std::chrono::milliseconds{50});
	}

	struct Blocker final : public Task {
		void run() noexcept override { mayGoOn.get_future().wait(); }

		std::promise<void> mayGoOn;
	};

	Blocker	_blocker;
	bool	_goesOn{false};
};

TEST_P(TestSendThread, onlyDelaysLargeResponses) {
	auto const content = pattern(1024 * 1024, 11);
	put("big", content);
	auto client = openFile("big");
	auto other = openFile("big");
	requestLarge(*client);
	EXPECT_FALSE(client->hasResponse());
	EXPECT_TRUE(content.substr(5, 100) == dataOf(other->call(styxe::Request::Read{2, 5, 100})));
	EXPECT_FALSE(client->hasResponse());

	goOn();
	EXPECT_TRUE(content.substr(0, MaxCount) == dataOf(client->receive()));
}

TEST_P(TestSendThread, copiesAreSentByItToo) {
	auto const content = pattern(1024 * 1024, 12);
	put("big", content);
	std::vector<impl::PipedData> all;
	while (auto pipe = server().pipes().take()) {
		all.push_back(mv(*pipe));
	}

	auto client = openFile("big");
	requestLarge(*client);
	EXPECT_FALSE(client->hasResponse());
	goOn();
	EXPECT_TRUE(content.substr(0, MaxCount) == dataOf(client->receive()));
}

TEST_P(TestSendThread, descriptorIsNotUsedAgainWhileItMaySend) {
	put("secret", std::string(1024 * 1024, 'S'));
	auto client = openFile("secret");
	requestLarge(*client);
	auto ending = server().terminateMeanwhile();
	EXPECT_TRUE(client->isClosed());  // The client does not have to wait for the thread

	// If the socket was closed now, one of these would have its number, and get the data
	int pairs[16][2];
	for (auto& pair : pairs) {
		ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
	}
	goOn();
	ending.join();
	for (auto const& pair : pairs) {
		char probe;
		EXPECT_EQ(-1, ::read(pair[0], &probe, 1));
		EXPECT_EQ(-1, ::read(pair[1], &probe, 1));
		::close(pair[0]);
		::close(pair[1]);
	}
}

INSTANTIATE_TEST_SUITE_P(ByThread, TestSendThread, ::testing::Values(true));

#endif  // __linux__


TEST_F(TestDiskSession, qidsBelongToTheFiles) {
	put("a", "1");
	put("b", "1");
	auto client = connectToDisk();
	auto const pathOf = [&](StringView name) {
		auto const walked = client.walk(RootFid, 2, name);
		client.call(styxe::Request::Clunk{2});
		return std::get<styxe::Response::Walk>(walked).qids[0].path;
	};

	auto const a = pathOf("a");
	EXPECT_NE(a, pathOf("b"));
	for (int i = 0; i < 300; ++i) {  // Until the VFS has forgotten about the file
		auto const name = "file" + std::to_string(i);
		put(name.c_str(), "");
		pathOf(StringView{name.c_str()});
	}
	EXPECT_EQ(a, pathOf("a"));

	fs::rename(_disk / "a", _disk / "c");
	EXPECT_EQ(a, pathOf("c"));
}

TEST_F(TestDiskSession, fidsKeepTheirFiles) {
	put("notes", "text");
	fs::create_directories(_disk / "dir" / "sub");
	auto client = connectToDisk();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walkPath(RootFid, 3, {"dir", "sub"})));
	for (int i = 0; i < 300; ++i) {
		auto const name = "file" + std::to_string(i);
		put(name.c_str(), "");
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 4, StringView{name.c_str()})));
		ASSERT_TRUE(is<styxe::Response::Clunk>(client.call(styxe::Request::Clunk{4})));
	}
	EXPECT_EQ(4U, attributesOf(client, 2).size);

	// '..' leads up, but not out of the attached tree
	auto const root = attributesOf(client, RootFid).qid.path;
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walkPath(3, 5, {"..", ".."})));
	EXPECT_EQ(root, attributesOf(client, 5).qid.path);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walkPath(3, 6, {"..", "..", "..", ".."})));
	EXPECT_EQ(root, attributesOf(client, 6).qid.path);

	// The name now belongs to another file: do not remove that one
	fs::rename(_disk / "notes", _disk / "moved");
	put("notes", "another");
	EXPECT_NE(0U, lerror(client.call(styxe::Request::Remove{2})));
	EXPECT_EQ("another", get("notes"));
	EXPECT_EQ("text", get("moved"));
}

TEST_F(TestDiskSession, linuxMovesBetweenDirectories) {
	put("a", "1");
	put("b", "2");
	fs::create_directory(_disk / "dir");
	put("dir/b", "3");
	auto client = connectToDisk();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "dir")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(
					client.call(styxe::_9P2000L::Request::RenameAt{RootFid, "b", 2, "b"})));
	EXPECT_EQ("2", get("dir/b"));

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "a")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::Rename>(client.call(styxe::_9P2000L::Request::Rename{3, 2, "c"})));
	EXPECT_EQ("1", get("dir/c"));

	EXPECT_EQ(static_cast<uint32>(GenericError::INVAL),
			  lerror(client.call(styxe::_9P2000L::Request::RenameAt{2, "c", RootFid, "../escaped"})));
	EXPECT_FALSE(fs::exists(_disk.parent_path() / "escaped"));
}

TEST_F(TestDiskSession, linuxSymbolicLinksAreTextOnly) {
	std::ofstream{_directory.file("secret")} << "secret";
	auto client = connectToDisk();
	auto const made = client.call(styxe::_9P2000L::Request::Symlink{RootFid, "link", "../secret", 0});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::Symlink>(made));
	EXPECT_EQ(static_cast<byte>(styxe::QidType::LINK), std::get<styxe::_9P2000L::Response::Symlink>(made).qid.type);

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "link")));
	EXPECT_EQ(0120000U, attributesOf(client, 2).mode & 0170000U);
	auto const target = client.call(styxe::_9P2000L::Request::ReadLink{2});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::ReadLink>(target));
	EXPECT_EQ("../secret", asString(std::get<styxe::_9P2000L::Response::ReadLink>(target).target));
	EXPECT_NE(0U, lerror(client.call(styxe::_9P2000L::Request::LOpen{2, 0})));
	EXPECT_NE(0U, lerror(client.call(styxe::_9P2000L::Request::ReadLink{RootFid})));
	EXPECT_NE(0U, lerror(client.call(styxe::_9P2000L::Request::Symlink{RootFid, "../out", "x", 0})));
}

TEST_F(TestDiskSession, linuxListingGoesOnWhileFilesAreRemoved) {
	constexpr size_t Count = 1000;
	for (size_t i = 0; i < Count; ++i) {
		put(("file" + std::to_string(i)).c_str(), "");
	}
	fs::create_directory(_disk / "dir");

	auto client = connectToDisk();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, 0})));
	size_t removed = 0;
	for (uint64 offset = 0;;) {
		std::vector<std::string> names;
		auto const listing = client.call(styxe::_9P2000L::Request::ReadDir{2, offset, 1000});
		ASSERT_TRUE(is<styxe::_9P2000L::Response::ReadDir>(listing));
		auto const data = std::get<styxe::_9P2000L::Response::ReadDir>(listing).data;
		if (data.empty()) {
			break;
		}
		for (auto const& entry : styxe::_9P2000L::DirEntryReader{data}) {
			offset = entry.offset;
			auto const isDir = entry.qid.type == static_cast<byte>(styxe::QidType::DIR);
			EXPECT_EQ(isDir ? 4 : 8, entry.type);
			if (!isDir) {
				names.push_back(asString(entry.name));
			}
		}
		for (auto const& name : names) {
			ASSERT_TRUE(is<styxe::_9P2000L::Response::UnlinkAt>(
							client.call(styxe::_9P2000L::Request::UnlinkAt{RootFid, StringView{name.c_str()}, 0})));
			removed += 1;
		}
	}
	EXPECT_EQ(Count, removed);
}

TEST_F(TestDiskSession, baseListingGoesOnWhileFilesAreRemoved) {
	constexpr size_t Count = 200;
	for (size_t i = 0; i < Count; ++i) {
		put(("file" + std::to_string(i)).c_str(), "");
	}

	auto client = connectToDisk(styxe::kProtocolVersion);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{2, styxe::OpenMode::READ})));
	auto const listFrom = [&client](uint64 offset) {
		return TestLargeReads::dataOf(client.call(styxe::Request::Read{2, offset, 1000}));
	};

	auto const first = listFrom(0);
	auto const second = listFrom(first.size());
	EXPECT_NE(first, second);
	EXPECT_EQ(first, listFrom(0));  // From the beginning again
	EXPECT_EQ(second, listFrom(first.size()));
	EXPECT_TRUE(isError(client.call(styxe::Request::Read{2, first.size() + 1, 1000})));  // Not where an entry starts

	std::set<std::string> names;
	uint64 offset = 0;
	for (auto part = listFrom(0); !part.empty(); part = listFrom(offset)) {
		offset += part.size();
		for (size_t at = 0; at < part.size();) {
			constexpr size_t NameAt = 41;
			auto const sizeAt = [&part](size_t position) {
				auto const low = static_cast<byte>(part[position]);
				auto const high = static_cast<byte>(part[position + 1]);
				return static_cast<size_t>(low | (high << 8));
			};
			auto const name = part.substr(at + NameAt + 2, sizeAt(at + NameAt));
			EXPECT_TRUE(names.insert(name).second);
			EXPECT_TRUE(fs::remove(_disk / name));
			at += 2 + sizeAt(at);
		}
	}
	EXPECT_EQ(Count, names.size());
}

TEST_F(TestDiskSession, walkGoesDownAndUpAtOnce) {
	fs::create_directories(_disk / "a" / "b");
	put("a/b/file", "text");
	auto client = connectToDisk(styxe::kProtocolVersion);

	auto const walked = client.walkPath(RootFid, 2, {"a", ".", "b", "..", "b", "file"});
	ASSERT_TRUE(is<styxe::Response::Walk>(walked));
	auto const response = std::get<styxe::Response::Walk>(walked);
	ASSERT_EQ(6U, response.qids.size());
	EXPECT_EQ(response.qids[0].path, response.qids[1].path);
	EXPECT_EQ(response.qids[0].path, response.qids[3].path);
	EXPECT_EQ(response.qids[2].path, response.qids[4].path);
	EXPECT_NE(response.qids[0].path, response.qids[2].path);
	EXPECT_EQ("file", asString(client.stat(2).name));

	// A fid that ends with "." still knows where its directory is
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walkPath(RootFid, 3, {"a", "b", "."})));
	auto stat = dontTouch();
	stat.name = "renamed";
	EXPECT_TRUE(is<styxe::Response::WStat>(client.call(wstat(3, stat))));
	EXPECT_TRUE(fs::exists(_disk / "a" / "renamed" / "file"));

	auto const partial = client.walkPath(RootFid, 4, {"a", "renamed", "missing", "file"});
	ASSERT_TRUE(is<styxe::Response::Walk>(partial));
	EXPECT_EQ(2U, std::get<styxe::Response::Walk>(partial).qids.size());
}

TEST_F(TestDiskSession, linuxListingFillsLargeReplies) {
	constexpr size_t Count = 1000;
	for (size_t i = 0; i < Count; ++i) {
		put(("file" + std::to_string(i)).c_str(), "");
	}

	constexpr styxe::size_type LargeMessage = 256 * 1024;
	auto client = Client{_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion, LargeMessage};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("me", "/disk", LargeMessage)));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, 0})));
	auto const listing = client.call(styxe::_9P2000L::Request::ReadDir{2, 0, LargeMessage});
	ASSERT_TRUE(is<styxe::_9P2000L::Response::ReadDir>(listing));
	auto const data = std::get<styxe::_9P2000L::Response::ReadDir>(listing).data;
	EXPECT_LT(8192U, data.size());

	std::set<std::string> names;
	std::set<uint64> ids;
	for (auto const& entry : styxe::_9P2000L::DirEntryReader{data}) {
		names.insert(asString(entry.name));
		ids.insert(entry.qid.path);
		EXPECT_EQ(0U, entry.qid.version);  // Not known here: only the path and the type tell something
	}
	EXPECT_EQ(names.size(), ids.size());
	EXPECT_EQ(Count, names.size());
}

TEST_F(TestDiskSession, baseProtocolServesTheDisk) {
	ASSERT_EQ(0, chmod(_disk.c_str(), 0750));
	put("notes", "text");
	auto client = connectToDisk(styxe::kProtocolVersion);

	// Without a umask of their own, clients rely on the directory to limit the permissions
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	ASSERT_TRUE(is<styxe::Response::Create>(
					client.call(styxe::Request::Create{2, "new", 0666, styxe::OpenMode::RDWR})));
	EXPECT_EQ(fs::perms::none, fs::status(_disk / "new").permissions() & fs::perms::others_all);
	EXPECT_EQ("new", asString(client.stat(2).name));

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3)));
	ASSERT_TRUE(is<styxe::Response::Open>(client.call(styxe::Request::Open{3, styxe::OpenMode::READ})));
	auto const listing = readAll(client, 3, 4096);
	EXPECT_NE(std::string::npos, listing.find("notes"));
	EXPECT_NE(std::string::npos, listing.find("new"));

	auto stat = dontTouch();
	stat.name = "renamed";
	stat.length = 2;
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 4, "notes")));
	ASSERT_TRUE(is<styxe::Response::WStat>(client.call(wstat(4, stat))));
	EXPECT_EQ("te", get("renamed"));
	EXPECT_EQ("renamed", asString(client.stat(4).name));
	ASSERT_TRUE(is<styxe::Response::Remove>(client.call(styxe::Request::Remove{4})));
	EXPECT_FALSE(fs::exists(_disk / "renamed"));
}

/// Whether the file system of the tests can tell of changes.
#define SKIP_WITHOUT_NEWS(client) \
	if ((askToWatch(client, RootFid).valid & WatchAttribute) == 0) { \
		GTEST_SKIP() << "changes of files can not be watched here"; \
	}

TEST_F(TestDiskSession, tellsWhatProgramsChange) {
	put("notes", "text");
	auto client = connectToDisk(ChangesVersion);
	openNews(client);
	SKIP_WITHOUT_NEWS(client);
	auto const root = watch(client, RootFid);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	auto const notes = watch(client, 2);

	// By another process: changes by this one are those of the server
	auto const inShell = [this](std::string const& command) {
		return std::system(("cd '" + _disk.string() + "' && " + command).c_str());
	};
	auto const has = [](std::vector<News> const& news, News const& expected) {
		return std::find(news.begin(), news.end(), expected) != news.end();
	};

	awaitNews(client);
	ASSERT_EQ(0, inShell("echo more >> notes"));
	EXPECT_TRUE(has(receiveNews(client), {ChangeKind::Content, notes, ""}));

	// Writing and closing are two events
	awaitNews(client);
	runServer();
	if (client.hasResponse()) {
		receiveNews(client);
		awaitNews(client);
		runServer();
	}
	ASSERT_FALSE(client.hasResponse());

	// The answer to a request comes after everything that has happened before it, also if the server sees the request
	// first. So the server has read its header already when the file is made, and then finds the rest of it first.
	byte const header[] = {19, 0, 0, 0, 24, 0x77, 0x77};
	byte const payload[] = {2, 0, 0, 0, 0xFF, 0x07, 0, 0, 0, 0, 0, 0};
	client.send(wrapMemory(header));
	runServer();
	client.send(wrapMemory(payload));
	ASSERT_EQ(0, inShell("touch new"));
	EXPECT_TRUE(has(receiveNews(client), {ChangeKind::Name, root, "new"}));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(client.receive()));
	EXPECT_EQ(0x7777, client.receivedTag());
}

TEST_F(TestDiskSession, clientsTellEachOther) {
	put("notes", "text");
	auto client = connectToDisk(ChangesVersion);
	openNews(client);
	SKIP_WITHOUT_NEWS(client);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "notes")));
	auto const notes = watch(client, 2);
	auto writer = connectToDisk();
	ASSERT_TRUE(is<styxe::Response::Walk>(writer.walk(RootFid, 2, "notes")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(writer.call(styxe::_9P2000L::Request::LOpen{2, LinuxReadWrite})));

	awaitNews(client);
	ASSERT_TRUE(is<styxe::Response::Write>(writer.call(styxe::Request::Write{{2, 0}, StringView{"TEXT"}.view()})));
	EXPECT_EQ((std::vector<News>{{ChangeKind::Content, notes, ""}}), receiveNews(client));
	awaitNews(client);
	runServer();
	EXPECT_FALSE(client.hasResponse());  // The kernel does not tell it once more
}

TEST_F(TestDiskSession, filesThatCanNotBeWatched) {
	if (getuid() == 0) {
		GTEST_SKIP() << "root may read everything";
	}
	put("secret", "text");
	ASSERT_EQ(0, chmod((_disk / "secret").c_str(), 0));
	auto client = connectToDisk(ChangesVersion);
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "secret")));
	EXPECT_EQ(AttributesMask::GET_BASIC, askToWatch(client, 2).valid);
}

TEST_F(TestDiskSession, nothingWaitsForChangesAfterTheSession) {
	{
		auto client = connectToDisk(ChangesVersion);
		openNews(client);
		SKIP_WITHOUT_NEWS(client);
		awaitNews(client);
		runServer();
	}
	runServer();

	put("notes", "changed");
	auto const begin = std::chrono::steady_clock::now();
	server().turn(std::chrono::milliseconds{50});  // Nothing ends it early
	EXPECT_LE(std::chrono::milliseconds{50}, std::chrono::steady_clock::now() - begin);
}


//----------------------------------------------------------------------------------------------------------------------
// Operations on names that wait for a disk
//----------------------------------------------------------------------------------------------------------------------

namespace {

/// Files of the host, on a disk that takes its time for operations on names and to open files.
struct SlowTree final : public kasofs::TreeFilesystem {
	using INode = kasofs::INode;
	template <typename T>
	using Result = kasofs::Result<T>;
	using Kind = kasofs::TreeRequest::Kind;

	/// What an operation is for the disk.
	static constexpr size_type accessOf(Kind kind) noexcept { return 100 + static_cast<size_type>(kind); }

	struct Task final : public kasofs::TreeTask {
		Task(std::unique_ptr<kasofs::TreeTask>&& hostTask, std::shared_ptr<SlowFs::Disk> slowDisk, Kind requestKind)
			: task{mv(hostTask)}
			, disk{mv(slowDisk)}
			, kind{requestKind}
		{}

		void run() noexcept override {
			disk->access(accessOf(kind));
			task->run();
		}
		Result<Made> take() override { return task->take(); }

		std::unique_ptr<kasofs::TreeTask>	task;
		std::shared_ptr<SlowFs::Disk>		disk;
		Kind								kind;
	};

	SlowTree(std::unique_ptr<kasofs::HostFS>&& hostFs, std::shared_ptr<SlowFs::Disk> slowDisk)
		: host{mv(hostFs)}
		, disk{mv(slowDisk)}
	{}

	Result<std::unique_ptr<kasofs::TreeTask>> prepare(kasofs::TreeRequest const& request) override {
		using Prepared = Result<std::unique_ptr<kasofs::TreeTask>>;
		auto maybeTask = host->prepare(request);
		return maybeTask ? Prepared{types::okTag, std::make_unique<Task>(maybeTask.moveResult(), disk, request.kind)}
						 : mv(maybeTask);
	}

	// The rest is as fast as the host
	Result<INode> root() override { return host->root(); }
	bool userCan(kasofs::User user, INode const& node, kasofs::Permissions op) const noexcept override {
		return host->userCan(user, node, op);
	}
	Result<INode> stat(INode const& node) noexcept override { return host->stat(node); }
	Result<INode> lookup(INode const& dir, StringView name) override { return host->lookup(dir, name); }
	Result<NewFile> createFile(INode const& dir, StringView name, kasofs::FilePermissions perms,
							   kasofs::Permissions op) override { return host->createFile(dir, name, perms, op); }
	Result<INode> createDirectory(INode const& dir, StringView name, kasofs::FilePermissions perms) override {
		return host->createDirectory(dir, name, perms);
	}
	Result<INode> createSymlink(INode const& dir, StringView name, StringView target) override {
		return host->createSymlink(dir, name, target);
	}
	Result<size_type> readSymlink(INode const& node, MutableMemoryView dest) override {
		return host->readSymlink(node, dest);
	}
	Result<void> link(INode const& dir, StringView name, INode const& target) override {
		return host->link(dir, name, target);
	}
	Result<void> remove(INode const& dir, StringView name) override { return host->remove(dir, name); }
	Result<void> rename(INode const& fromDir, StringView from, INode const& toDir, StringView to,
						bool replaces) override { return host->rename(fromDir, from, toDir, to, replaces); }
	Result<void> setAttributes(INode const& node, INode const& wanted) override {
		return host->setAttributes(node, wanted);
	}
	Result<void> readDirectory(INode const& dir, uint64 offset, kasofs::EntryDetail detail,
							   EntryVisitor const& visitor) override {
		return host->readDirectory(dir, offset, detail, visitor);
	}
	Result<Space> space(INode const& node) override { return host->space(node); }
	kasofs::FilePermissions defaultFilePermissions(NodeType type) const noexcept override {
		return host->defaultFilePermissions(type);
	}
	Result<INode> createNode(NodeType type, kasofs::User owner, kasofs::FilePermissions perms) override {
		return host->createNode(type, owner, perms);
	}
	Result<void> destroyNode(INode& node) override { return host->destroyNode(node); }
	Result<OpenFID> open(INode& node, kasofs::Permissions op) override { return host->open(node, op); }
	Result<size_type> read(OpenFID fid, INode& node, size_type offset, MutableMemoryView dest) override {
		return host->read(fid, node, offset, dest);
	}
	Result<size_type> write(OpenFID fid, INode& node, size_type offset, MemoryView src) override {
		return host->write(fid, node, offset, src);
	}
	Result<size_type> seek(OpenFID fid, INode& node, size_type offset, SeekDirection direction) override {
		return host->seek(fid, node, offset, direction);
	}
	Result<void> close(OpenFID fid, INode& node) override { return host->close(fid, node); }
	Result<std::shared_ptr<kasofs::SharedContent>> share(OpenFID fid) override { return host->share(fid); }
	Result<void> watch(INode const&) override { return Ok(); }  // Changes by other processes are not of interest here

	std::unique_ptr<kasofs::HostFS>	host;
	std::shared_ptr<SlowFs::Disk>	disk;
};


struct TestSlowNames : public TestDiskSession {
	using Kind = kasofs::TreeRequest::Kind;

	std::unique_ptr<kasofs::Filesystem>
	wrapDriver(std::unique_ptr<kasofs::HostFS>&& host) override {
		return std::make_unique<SlowTree>(mv(host), _slow);
	}

	void SetUp() override {
		put("file", "text");
		TestDiskSession::SetUp();
		auto const maybeFs = _vfs.registerFilesystem<SlowFs>(_slow);
		ASSERT_TRUE(maybeFs.isOk());
		ASSERT_TRUE(_vfs.mknode(_vfs.rootId(), "slow", *maybeFs, 0, Owner, kasofs::FilePermissions{0666}).isOk());
	}

	void TearDown() override {
		_slow->release({1});
		for (auto const kind : {Kind::CreateFile, Kind::CreateDirectory, Kind::CreateSymlink, Kind::Open, Kind::Link,
								Kind::Remove, Kind::Rename}) {
			release(kind);
		}
		TestSession::TearDown();
	}

	void release(Kind kind) { _slow->release({SlowTree::accessOf(kind)}); }

	/// Wait until a thread does an operation.
	void waitFor(Kind kind) {
		runServer();
		_slow->waitFor(SlowTree::accessOf(kind));
	}

	/// One that does not wait for the disk.
	static styxe::_9P2000L::Request::GetAttr anyRequest() {
		return {RootFid, styxe::_9P2000L::AttributesMask::GET_ALL};
	}

	static bool isAnswering(Client& client) {
		return is<styxe::_9P2000L::Response::GetAttr>(client.call(anyRequest()));
	}

	/// Send a request, which must hold up its own session until the disk is ready, and nobody else.
	template <typename Response, typename Request>
	void expectWaits(Client& client, Client& other, Kind kind, Request const& request) {
		client.post(request);
		client.post(anyRequest());
		waitFor(kind);
		EXPECT_TRUE(isAnswering(other));
		runServer();
		EXPECT_FALSE(client.hasResponse());

		release(kind);
		EXPECT_TRUE(is<Response>(client.receive())) << static_cast<int>(kind);
		EXPECT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(client.receive()));
	}

	std::shared_ptr<SlowFs::Disk>	_slow{std::make_shared<SlowFs::Disk>()};
};

}  // anonymous namespace


TEST_F(TestSlowNames, holdUpTheirSessionOnly) {
	auto client = connectToDisk();
	auto other = connectToDisk();
	for (styxe::Fid const fid : {2, 3, 4}) {
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, fid)));
	}
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 5, "file")));

	namespace L = styxe::_9P2000L;
	expectWaits<L::Response::LCreate>(client, other, Kind::CreateFile,
									  L::Request::LCreate{2, "new", LinuxReadWrite, 0644, 0});
	expectWaits<L::Response::MkDir>(client, other, Kind::CreateDirectory, L::Request::MkDir{RootFid, "dir", 0755, 0});
	expectWaits<L::Response::Symlink>(client, other, Kind::CreateSymlink,
									  L::Request::Symlink{RootFid, "symlink", "file", 0});
	expectWaits<L::Response::Link>(client, other, Kind::Link, L::Request::Link{RootFid, 5, "second"});
	expectWaits<L::Response::RenameAt>(client, other, Kind::Rename,
									   L::Request::RenameAt{RootFid, "second", RootFid, "third"});
	expectWaits<L::Response::UnlinkAt>(client, other, Kind::Remove, L::Request::UnlinkAt{RootFid, "third", 0});
	expectWaits<L::Response::LOpen>(client, other, Kind::Open, L::Request::LOpen{5, LinuxReadWrite});

	EXPECT_TRUE(fs::exists(_disk / "new"));
	EXPECT_TRUE(fs::is_directory(_disk / "dir"));
	EXPECT_TRUE(fs::is_symlink(_disk / "symlink"));
	EXPECT_FALSE(fs::exists(_disk / "third"));
	EXPECT_EQ("text", readAll(client, 5));
}

TEST_F(TestSlowNames, requestsAfterThemFindWhatTheyLeave) {
	auto client = connectToDisk();
	client.post(styxe::Request::Walk{{RootFid, 2}, {}});
	client.post(styxe::_9P2000L::Request::LCreate{2, "new", LinuxReadWrite, 0644, 0});
	client.post(styxe::Request::Write{{2, 0}, StringView{"data"}.view()});
	waitFor(Kind::CreateFile);
	client.post(styxe::_9P2000L::Request::RenameAt{RootFid, "new", RootFid, "newer"});
	client.post(styxe::_9P2000L::Request::UnlinkAt{RootFid, "newer", 0});
	client.post(styxe::_9P2000L::Request::UnlinkAt{RootFid, "newer", 0});
	runServer();

	release(Kind::CreateFile);
	EXPECT_TRUE(is<styxe::Response::Walk>(client.receive()));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::LCreate>(client.receive()));
	EXPECT_TRUE(is<styxe::Response::Write>(client.receive()));
	waitFor(Kind::Rename);
	EXPECT_FALSE(_slow->hasBegun(SlowTree::accessOf(Kind::Remove)));
	release(Kind::Rename);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(client.receive()));
	release(Kind::Remove);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::UnlinkAt>(client.receive()));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::LError>(client.receive()));  // It is gone
}

TEST_F(TestSlowNames, earlierReadsCanOverlapThem) {
	auto client = Client{_iocontext, _socketPath, styxe::_9P2000L::kProtocolVersion};
	ASSERT_TRUE(is<styxe::Response::Attach>(client.attach("me")));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "slow")));
	ASSERT_TRUE(is<styxe::_9P2000L::Response::LOpen>(client.call(styxe::_9P2000L::Request::LOpen{2, 0})));
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "disk")));

	client.post(styxe::Request::Read{2, 1, 4});
	client.post(styxe::_9P2000L::Request::MkDir{3, "dir", 0755, 0});
	client.post(anyRequest());
	waitFor(Kind::CreateDirectory);
	_slow->waitFor(1);

	_slow->release({1});
	EXPECT_TRUE(is<styxe::Response::Read>(client.receive()));
	runServer();
	EXPECT_FALSE(client.hasResponse());  // What comes after the operation still waits for it

	release(Kind::CreateDirectory);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::MkDir>(client.receive()));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::GetAttr>(client.receive()));
}

TEST_F(TestSlowNames, failuresAreReported) {
	release(Kind::CreateFile);
	release(Kind::CreateDirectory);
	release(Kind::Remove);
	auto client = connectToDisk();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
	auto const expectError = [&client](auto const& request, GenericError expected) {
		auto const response = client.call(request);
		ASSERT_TRUE(is<styxe::_9P2000L::Response::LError>(response));
		EXPECT_EQ(static_cast<uint32>(expected), std::get<styxe::_9P2000L::Response::LError>(response).ecode);
	};
	expectError(styxe::_9P2000L::Request::LCreate{2, "file", LinuxReadWrite, 0644, 0}, GenericError::EXIST);
	expectError(styxe::_9P2000L::Request::MkDir{2, "file", 0755, 0}, GenericError::EXIST);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::LCreate>(  // The fid still names the directory
					client.call(styxe::_9P2000L::Request::LCreate{2, "new", LinuxReadWrite, 0644, 0})));

	// A remove takes the fid in any case
	fs::create_directory(_disk / "dir");
	put("dir/inside", "");
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3, "dir")));
	auto const response = client.call(styxe::Request::Remove{3});
	EXPECT_TRUE(is<styxe::_9P2000L::Response::LError>(response));
	EXPECT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 3)));
}

TEST_F(TestSlowNames, removedAndRenamedByFidWhileOthersRename) {
	release(Kind::Rename);
	put("second", "");
	auto client = connectToDisk();
	auto other = connectToDisk();
	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "second")));
	client.post(styxe::Request::Remove{2});
	waitFor(Kind::Remove);
	// The name that the server knows for the file changes while the thread uses the old one
	auto const rename = styxe::_9P2000L::Request::RenameAt{RootFid, "second", RootFid,
														   "a name that is far too long for a small string"};
	EXPECT_TRUE(is<styxe::_9P2000L::Response::RenameAt>(other.call(rename)));
	release(Kind::Remove);
	EXPECT_TRUE(is<styxe::_9P2000L::Response::LError>(client.receive()));

	ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2, "file")));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::Rename>(
					client.call(styxe::_9P2000L::Request::Rename{2, RootFid, "renamed"})));
	EXPECT_EQ("text", get("renamed"));
	EXPECT_TRUE(is<styxe::Response::Remove>(client.call(styxe::Request::Remove{2})));  // By its new name
	EXPECT_FALSE(fs::exists(_disk / "renamed"));
}

TEST_F(TestSlowNames, happenAndAreToldWhenTheirSessionHasEnded) {
	auto watcher = connectToDisk(ChangesVersion);
	openNews(watcher);
	auto const root = watch(watcher, RootFid);
	awaitNews(watcher);
	{
		auto client = connectToDisk();
		client.post(styxe::_9P2000L::Request::MkDir{RootFid, "dir", 0755, 0});
		waitFor(Kind::CreateDirectory);
	}
	{
		auto client = connectToDisk(styxe::kProtocolVersion);
		ASSERT_TRUE(is<styxe::Response::Walk>(client.walk(RootFid, 2)));
		client.post(styxe::Request::Create{2, "temporary", 0644, styxe::OpenMode::RDWR | styxe::OpenMode::RCLOSE});
		waitFor(Kind::CreateFile);
	}
	runServer();

	release(Kind::CreateDirectory);
	EXPECT_EQ((std::vector<News>{{ChangeKind::Name, root, "dir"}}), receiveNews(watcher));
	EXPECT_TRUE(fs::is_directory(_disk / "dir"));

	release(Kind::CreateFile);
	awaitNews(watcher);
	auto const news = receiveNews(watcher);
	ASSERT_FALSE(news.empty());
	EXPECT_EQ((News{ChangeKind::Name, root, "temporary"}), news.front());
	runServer();
	EXPECT_FALSE(fs::exists(_disk / "temporary"));  // It is removed with the fid, which went with the session
}

TEST_F(TestSlowNames, newConnectionWaitsForWorkOfTheEarlierOne) {
	auto const walk = [](Client& client, styxe::Fid to, std::string const& name) {
		auto const response = client.walk(RootFid, to, StringView{name.data(), static_cast<uint32>(name.size())});
		return is<styxe::Response::Walk>(response) ? 0U : lerror(response);
	};
	auto const	   first = std::string(32, 'a');
	constexpr auto Version = StringLiteral{"9P2000.L+ordered+creations"};
	{
		auto lost = connectToDisk(Version);
		ASSERT_EQ(0U, walk(lost, RootFid, "/connection/" + first));
		lost.post(styxe::_9P2000L::Request::MkDir{RootFid, "dir", 0755, 0});
		lost.post(styxe::_9P2000L::Request::MkDir{RootFid, "too late", 0755, 0});
		waitFor(Kind::CreateDirectory);
	}
	auto	   client = connectToDisk(Version);
	auto const name = "/connection/" + std::string(32, 'b') + "/" + first;
	for (int i = 0; i < 20; ++i) {
		ASSERT_EQ(static_cast<uint32>(GenericError::BUSY), walk(client, RootFid, name));
	}

	release(Kind::CreateDirectory);
	auto result = walk(client, RootFid, name);
	for (int i = 0; result != 0 && i < 1000; ++i) {
		std::this_thread::sleep_for(std::chrono::milliseconds{1});
		result = walk(client, RootFid, name);
	}
	ASSERT_EQ(0U, result);
	EXPECT_EQ(0U, walk(client, 5, "/made/" + first + "/1/dir"));
	EXPECT_FALSE(fs::exists(_disk / "too late"));
}

TEST_F(TestSlowNames, serverCanEndMeanwhile) {
	auto client = connectToDisk();
	client.post(styxe::_9P2000L::Request::MkDir{RootFid, "dir", 0755, 0});
	waitFor(Kind::CreateDirectory);
	auto ending = server().terminateMeanwhile();
	EXPECT_TRUE(client.isClosed());

	release(Kind::CreateDirectory);
	ending.join();
	EXPECT_TRUE(fs::exists(_disk / "dir"));
}

#endif  // __linux__
