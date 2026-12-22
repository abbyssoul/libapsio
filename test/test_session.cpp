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
#include <apsio/simpleServer.hpp>    // Class being tested.

#include "asio_utils.hpp"

#include <kasofs/extras/ramfsDriver.hpp>
#include <styxe/styxe.hpp>

#include <asio/local/stream_protocol.hpp>
#include <asio/read.hpp>
#include <asio/write.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <initializer_list>
#include <cstdio>  // std::remove
#include <filesystem>  // temp_directory_path
#include <stdexcept>
#include <string>
#include <type_traits>

#include <grp.h>  // getgrgid
#include <pwd.h>  // getpwuid
#include <unistd.h>  // getpid


using namespace Solace;
using namespace apsio;


namespace /*anonymous*/ {

constexpr styxe::Fid RootFid = 1;
constexpr uint32 DirBit = static_cast<uint32>(styxe::DirMode::DIR);
constexpr styxe::size_type MaxMessageSize = 8192;

kasofs::User const Owner{1, 1};
kasofs::User const Other{2, 2};
kasofs::User const Stranger{3999999, 3999998};  // Ids that no host account is expected to have


/// Users known to the test server, authenticated without an exchange of messages.
struct TestUsers final : public Auth::Strategy {
	TestUsers() noexcept {
		isRequired = false;
	}

	apsio::Result<kasofs::User>
	authenticate(StringView uname, Optional<uint32>, StringView, MemoryView) override {
		if (uname.equals("owner")) return Ok(Owner);
		if (uname.equals("other")) return Ok(Other);
		if (uname.equals("stranger")) return Ok(Stranger);

		return makeError(GenericError::PERM, "auth");
	}
};


/// A 9P client that speaks to the test server over a Unix socket, one request at a time.
struct Client {
	Client(asio::io_context& iocontext, std::string const& socketPath, StringView version = styxe::kProtocolVersion)
		: _iocontext{iocontext}
		, _socket{iocontext}
		, _version{version}
		, _parser{styxe::createResponseParser(version, MaxMessageSize - styxe::headerSize()).moveResult()}
	{
		_socket.connect(asio::local::stream_protocol::endpoint{socketPath});
	}

	/// Send a request and wait for the server to respond. Views in the response point into this client.
	template <typename Request>
	styxe::ResponseMessage call(Request const& request) {
		auto requestWriter = ByteWriter{wrapMemory(_requestBuffer)};
		// A session resumption, like a version request, is sent without a tag
		constexpr bool hasNoTag = std::is_same_v<Request, styxe::_9P2000E::Request::Session>;
		auto messageWriter = styxe::RequestWriter{requestWriter, hasNoTag ? styxe::kNoTag : ++_tag};
		messageWriter << request;
		asio::write(_socket, asio_buffer(requestWriter.viewWritten()));

		// The server runs on this thread: let it work until a response arrives.
		for (int i = 0; i < 1000 && _socket.available() < styxe::headerSize(); ++i) {
			_iocontext.run_one_for(std::chrono::milliseconds{5});
		}
		if (_socket.available() < styxe::headerSize()) {
			throw std::runtime_error("no response from the server");
		}

		auto response = wrapMemory(_responseBuffer);
		asio::read(_socket, asio_buffer(response.slice(0, styxe::headerSize())));
		auto headerReader = ByteReader{response.slice(0, styxe::headerSize())};
		auto const header = styxe::parseMessageHeader(headerReader).unwrap();

		auto const payload = response.slice(styxe::headerSize(), header.messageSize);
		asio::read(_socket, asio_buffer(payload));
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

		_socket.non_blocking(true);
		for (int i = 0; i < 1000; ++i) {
			_iocontext.run_one_for(std::chrono::milliseconds{5});

			asio::error_code ec;
			byte probe;
			auto const bytesRead = _socket.read_some(asio::buffer(&probe, 1), ec);
			if (ec == asio::error::eof) {
				return true;  // Closed without a response
			}
			if (!ec && bytesRead > 0) {
				return false;  // The server responded
			}
		}

		return false;
	}

	/// Negotiate the client's protocol version.
	styxe::ResponseMessage negotiate(StringView version) {
		return call(styxe::Request::Version{MaxMessageSize, version});
	}

	/// Negotiate the protocol version and attach RootFid to the tree 'aname' names, as the given user.
	styxe::ResponseMessage attach(StringView uname, StringView aname = {}) {
		auto version = negotiate(_version);
		auto const negotiated = std::get_if<styxe::Response::Version>(&version);
		if (!negotiated || !(negotiated->version == _version)) {
			throw std::runtime_error("version");
		}

		// 9P2000.u and 9P2000.L attach with a numeric user id too
		if (_version == styxe::_9P2000U::kProtocolVersion || _version == styxe::_9P2000L::kProtocolVersion) {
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
		auto pathWriter = ByteWriter{wrapMemory(pathBuffer)};
		auto encoder = styxe::Encoder{pathWriter};
		for (auto name : names) {
			encoder << name;
		}

		auto const nSegments = static_cast<styxe::WalkPath::size_type>(names.size());
		auto const path = styxe::WalkPath{nSegments, pathWriter.viewWritten()};
		return call(styxe::Request::Walk{{fid, newFid}, path});
	}

	/// Stat of the file that 'fid' names.
	styxe::Stat stat(styxe::Fid fid) {
		auto response = call(styxe::Request::Stat{fid});
		if (auto stat = std::get_if<styxe::Response::Stat>(&response)) {
			return stat->data;
		}

		throw std::runtime_error("stat");
	}

private:
	asio::io_context&					_iocontext;
	asio::local::stream_protocol::socket	_socket;
	StringView							_version;
	styxe::ResponseParser				_parser;
	styxe::Tag							_tag{0};

	byte _requestBuffer[MaxMessageSize];
	byte _responseBuffer[MaxMessageSize];
};


/// Name of a host account, as the server should report it: the account name, or the id as a number.
std::string expectedUserName(uint32 uid) {
	auto const* record = getpwuid(uid);  // NOLINT(runtime/threadsafe_fn): tests run on one thread
	return record ? std::string{record->pw_name} : std::to_string(uid);
}

std::string expectedGroupName(uint32 gid) {
	auto const* record = getgrgid(gid);  // NOLINT(runtime/threadsafe_fn): tests run on one thread
	return record ? std::string{record->gr_name} : std::to_string(gid);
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


struct TestSession : public ::testing::Test {

	void TearDown() override {
		if (_listener) {
			_listener->terminate();
		}
		_iocontext.poll();
		std::remove(_socketPath.c_str());
	}

	/// Start listening. With 'createsFiles', a 9P create of a regular file makes a RamFS node.
	void listen(bool createsFiles = true) {
		auto maybeRamFs = _vfs.registerFilesystem<kasofs::RamFS>(4096);
		ASSERT_TRUE(maybeRamFs.isOk());

		_socketPath = (std::filesystem::temp_directory_path() /
					   ("apsio-session-" + std::to_string(getpid()) + ".sock")).string();
		std::remove(_socketPath.c_str());
		auto maybeEndpoint = tryParseDialString(StringView{_dialString.assign("unix:" + _socketPath).c_str()});
		ASSERT_TRUE(maybeEndpoint.isOk());

		Auth::Policy::ACL acl{{"*", "*"}, std::make_unique<TestUsers>()};
		auto maybePolicy = makeArrayOf<Auth::Policy::ACL>(mv(acl));
		ASSERT_TRUE(maybePolicy.isOk());

		Server::Config config;
		config.authPolicy = Auth::Policy{maybePolicy.moveResult()};
		if (createsFiles) {
			config.newFileKind = Server::NodeKind{*maybeRamFs, kasofs::RamFS::kNodeType};
		}

		auto maybeListener = _server.listen(*maybeEndpoint, mv(config));
		ASSERT_TRUE(maybeListener.isOk());
		_listener = *maybeListener;
	}

	Client connect(StringView uname = "owner", StringView version = styxe::kProtocolVersion) {
		auto client = Client{_iocontext, _socketPath, version};
		if (!std::holds_alternative<styxe::Response::Attach>(client.attach(uname))) {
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
	asio::io_context	_iocontext;
	kasofs::Vfs			_vfs{Owner, kasofs::FilePermissions{0755}};
	SimpleServer		_server{_iocontext, _vfs};

	std::string			_socketPath;
	std::string			_dialString;
	std::shared_ptr<Server::ConnectionListener> _listener;
};

}  // anonymous namespace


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
	if (getpwuid(Stranger.uid) || getgrgid(Stranger.gid)) {  // NOLINT(runtime/threadsafe_fn): tests run on one thread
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
	EXPECT_EQ(1U, std::get<styxe::Response::Walk>(walked).nqids);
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
	EXPECT_EQ(3U, std::get<styxe::Response::Walk>(walked).nqids);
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
	EXPECT_EQ(1U, std::get<styxe::Response::Walk>(walked).nqids);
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

	EXPECT_TRUE(is<styxe::_9P2000L::Response::FSync>(client.call(styxe::_9P2000L::Request::FSync{RootFid, 0})));
	EXPECT_TRUE(is<styxe::_9P2000L::Response::Lock>(client.call(
					styxe::_9P2000L::Request::Lock{RootFid, styxe::_9P2000L::LockType::WriteLock, 0, 0, 0, 1, "c"})));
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
