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
#include "asyncServerSession.hpp"

#include "hostAccounts.hpp"

#include <styxe/styxe.hpp>

#include <solace/inplaceVector.hpp>
#include <solace/output_utils.hpp>
#include <solace/posixErrorDomain.hpp>

#include <algorithm>  // std::find_if
#include <cstring>	  // strlen
#include <iomanip>	  // std::setw
#include <iostream>	  // std::clog
#include <limits>
#include <new>  // std::bad_alloc
#include <optional>
#include <stdexcept>  // std::length_error
#include <utility>	  // std::to_underlying

#ifndef _WIN32
#include <sys/socket.h>  // SO_PEERCRED
#include <unistd.h>  // getpeereid
#endif
#if defined(__linux__)
#include <linux/sockios.h>  // SIOCOUTQ
#include <netinet/in.h>
#include <netinet/tcp.h>  // TCP_QUICKACK
#include <sys/ioctl.h>
#endif


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;



void apsio::logConnection(asio::local::stream_protocol::socket const& channel) {
	asio::error_code ec;  // The peer may be gone already
	auto const peer = channel.remote_endpoint(ec);
	std::clog << "Local connection from: '"
			  << peer << "'\n";
}

void apsio::logConnection(asio::ip::tcp::socket const& channel) {
	asio::error_code ec;  // The peer may be gone already
	auto const peer = channel.remote_endpoint(ec);
	std::clog << "Remote connection from: '"
			  << peer.address() << ':' << peer.port() << "'\n";
}


Auth::Peer
apsio::peerOf(asio::local::stream_protocol::socket& channel) noexcept {
#if defined(__linux__)
	ucred credentials{};
	socklen_t size = sizeof(credentials);
	if (getsockopt(channel.native_handle(), SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
		size == sizeof(credentials)) {
		return {kasofs::User{credentials.uid, credentials.gid}};
	}
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
	uid_t uid = 0;
	gid_t gid = 0;
	if (getpeereid(channel.native_handle(), &uid, &gid) == 0) {
		return {kasofs::User{uid, gid}};
	}
#else
	(void)channel;
#endif
	return {};
}


Auth::Peer
apsio::peerOf(asio::ip::tcp::socket&) noexcept {
	return {};
}


// NOTE: The only reason to have it here - is to not emit vtable in each translation unit.
void AsyncSessionBase::start() {}


namespace /*anonymous */ {

kasofs::Permissions
modeToOp(styxe::OpenMode mode) {
	switch (mode.mode & 0x03) {
	case styxe::OpenMode::READ:  return kasofs::Permissions::READ;
	case styxe::OpenMode::WRITE: return kasofs::Permissions::WRITE;
	case styxe::OpenMode::RDWR:  return kasofs::Permissions::READ | kasofs::Permissions::WRITE;
	case styxe::OpenMode::EXEC:  return kasofs::Permissions::EXEC;
	default:
		return 0;
	}
}


/// A name that a client may give to a new or renamed file: one path element.
bool
isValidName(StringView name) noexcept {
	return !name.empty() && !name.equals(".") && !name.equals("..") && !name.contains('/');
}


/// 9P wstat leaves a field unchanged when all of its bits are set, or when a string is empty.
template <typename T>
constexpr bool
isDontTouch(T value) noexcept {
	return value == static_cast<T>(~T{0});
}

bool
isDontTouch(styxe::Qid const& qid) noexcept {
	return isDontTouch(qid.path) && isDontTouch(qid.version) && isDontTouch(qid.type);
}


styxe::QidType
mapType(kasofs::INode const& inode) noexcept {
	switch (inode.kind) {
	case kasofs::NodeKind::Directory: return styxe::QidType::DIR;
	case kasofs::NodeKind::Symlink: return styxe::QidType::LINK;
	case kasofs::NodeKind::File:
	case kasofs::NodeKind::Special: break;
	}

	return styxe::QidType::FILE;
}

/**
 * Qid of a node. Its path must be unique among the files of the server: it is made of the node's id, which the
 * VFS never reuses, rather than of data of the node's driver, which several drivers can repeat.
 * A file of a mounted tree has a node only while it is used, so its own identity counts, together with its driver.
 * The first bit tells the two kinds apart: the VFS makes far fewer nodes than it would take to set it.
 */
styxe::Qid
nodeToQid(kasofs::INode::Id id, kasofs::INode const& inode) noexcept {
	constexpr auto FileIdBits = 56;
	auto const path = (inode.fileId == 0)
			? (static_cast<uint64>(id.gen) << 32) | id.index
			: (uint64{1} << 63) | ((uint64{inode.fsTypeId} & 0x7F) << FileIdBits)
					| (inode.fileId & ((uint64{1} << FileIdBits) - 1));

	return styxe::Qid {
		path,
		inode.version,
		static_cast<byte>(mapType(inode))
	};
}


uint32
kasofsPermissionsTo9pMode(kasofs::INode const& inode) noexcept {
	uint32 mode = inode.permissions.value & 0777;

	if (kasofs::isDirectory(inode)) {
		mode |= std::to_underlying(styxe::DirMode::DIR);
	}
	if (kasofs::isDirectory(inode) && inode.fileId == 0) {  // Directories in memory need no permission to search them
		if (inode.permissions.user().can(kasofs::Permissions::READ)) { mode |= 0100; }
		if (inode.permissions.group().can(kasofs::Permissions::READ)) { mode |= 0010; }
		if (inode.permissions.others().can(kasofs::Permissions::READ)) { mode |= 0001; }
	}

	// TODO(abbyssoul): Set .u extended attributes
	return mode;
}

styxe::Qid
authQid() noexcept {
	return styxe::Qid{0, 0, std::to_underlying(styxe::QidType::AUTH)};
}


/// Stat record of a node. Its owner and group names are views into 'names', valid until that is asked again.
styxe::Stat
nodeStats(kasofs::Vfs const& vfs, kasofs::Entry entry, kasofs::INode const& inode, OwnerNames& names) {
	styxe::Stat stats;

	stats.qid = nodeToQid(entry.nodeId, inode);
	stats.type = inode.fsTypeId;       //!< server type (for kernel use)
	stats.dev = inode.nodeTypeId;        //!< server subtype (for kernel use)
	stats.mode = kasofsPermissionsTo9pMode(inode);
	stats.atime = inode.atime;
	stats.mtime = inode.mtime;
	stats.length = inode.dataSize;

	// FIX root name:
	stats.name = (entry.nodeId == vfs.rootId())
			? StringLiteral{"/"}
			: entry.name;

	stats.uid = names.user(inode.owner.uid);
	stats.gid = names.group(inode.owner.gid);
	stats.muid = stats.uid;  // Modifications are not tracked: report the owner

	// Size the stats struct
	stats.size = styxe::DirListingWriter::sizeStat(stats);

	return stats;
}



/// 9P2000.u stat record: the base record plus numeric owner ids. Special files are not served: no extension.
styxe::_9P2000U::StatEx
unixStats(styxe::Stat const& stats, kasofs::INode const& inode) noexcept {
	styxe::_9P2000U::StatEx extended;
	static_cast<styxe::Stat&>(extended) = stats;
	extended.extension = StringView{};
	extended.n_uid = inode.owner.uid;
	extended.n_gid = inode.owner.gid;
	extended.n_muid = inode.owner.uid;  // Modifications are not tracked: report the owner
	extended.size = styxe::DirListingWriter::sizeStat(extended);

	return extended;
}


/**
 * Linux values that 9P2000.L carries: open(2) flags, file types and errno codes. The protocol defines them by their
 * Linux values, whatever the host the server runs on.
 */
struct Linux {
	static constexpr uint32 AccessMode = 03;  //!< O_ACCMODE
	static constexpr uint32 WriteOnly = 01;  //!< O_WRONLY
	static constexpr uint32 ReadWrite = 02;  //!< O_RDWR
	static constexpr uint32 Truncate = 01000;  //!< O_TRUNC
	static constexpr uint32 RemoveDirectory = 0x200;  //!< AT_REMOVEDIR of unlinkat(2)
	static constexpr uint32 DirectoryMode = 0040000;  //!< S_IFDIR
	static constexpr uint32 RegularMode = 0100000;  //!< S_IFREG
	static constexpr uint32 SymlinkMode = 0120000;  //!< S_IFLNK
	static constexpr uint32 NotSupported = 95;  //!< EOPNOTSUPP
	static constexpr uint32 V9fsMagic = 0x01021997;  //!< Filesystem type of 9P mounts
	static constexpr uint32 MaxNameLength = 255;
	static constexpr uint32 BlockSize = 4096;
	static constexpr size_t MaxPathLength = 4096;  //!< PATH_MAX

	/// File type bits of a mode. Special files have those of a regular file, but no permissions.
	static constexpr uint32
	fileType(kasofs::NodeKind kind) noexcept {
		return (kind == kasofs::NodeKind::Directory) ? DirectoryMode
			 : (kind == kasofs::NodeKind::Symlink) ? SymlinkMode : RegularMode;
	}
};


/// 9P open mode of Linux open(2) flags.
styxe::OpenMode
openModeOf(uint32 flags) noexcept {
	byte mode = styxe::OpenMode::READ;
	switch (flags & Linux::AccessMode) {
	case Linux::WriteOnly: mode = styxe::OpenMode::WRITE; break;
	case Linux::ReadWrite: mode = styxe::OpenMode::RDWR; break;
	default: break;
	}

	if ((flags & Linux::Truncate) != 0) {
		mode |= styxe::OpenMode::TRUNC;
	}

	return styxe::OpenMode{mode};
}


/// Largest file a 9P2000.e short read returns. Larger files are read with walk, open and read.
constexpr size_t MaxShortReadSize = 8192;

/// Largest part of a directory that a 9P2000.L readdir returns. More takes longer to make, and others wait for that.
constexpr size_t MaxListingSize = 64 * 1024;


/// A version the server speaks: one of the 9P2000 dialects.
struct NegotiatedVersion {
	StringView	version;
	Dialect		dialect{Dialect::Base};
	StringView	announced{version};  //!< What the client is told: the version, and promises that it has asked for
	bool		tellsChanges{false};
};

/// Versions with the promises that a client can ask for: that requests are ordered, @see docs/ordered-requests.md, and
/// that it is told of changes, @see docs/change-news.md.
constexpr StringLiteral OrderedVersion{"9P2000.L+ordered"};
constexpr StringLiteral ChangesVersion{"9P2000.L+changes"};
constexpr StringLiteral OrderedChangesVersion{"9P2000.L+ordered+changes"};

/// Name to walk to for news about changes. No file can have it.
constexpr StringLiteral ChangesName{"/changes"};

/// Bit of the masks of getattr: the client asks to be told of changes of the file, and the server agrees.
constexpr uint64 WatchAttribute = uint64{1} << 63;

/// Tell whether a client asks for a promise: "9P2000.L+a+b" asks for 'a' and 'b'.
bool
asksForPromise(StringView requestedVersion, StringView promise) noexcept {
	auto isAsked = false;
	requestedVersion.split('+', [&](StringView part) { isAsked = isAsked || part == promise; });
	return isAsked;
}

/**
 * Select the version to speak for a client's proposal. An extension that is proposed and served is selected;
 * any other "9P2000…" proposal falls back to the base protocol, as 9P allows; anything else is unknown.
 */
Optional<NegotiatedVersion>
selectProtocol(StringView requestedVersion) noexcept {
	if (requestedVersion == styxe::_9P2000U::kProtocolVersion) {
		return NegotiatedVersion{styxe::_9P2000U::kProtocolVersion, Dialect::Unix};
	}
	if (requestedVersion == styxe::_9P2000E::kProtocolVersion) {
		return NegotiatedVersion{styxe::_9P2000E::kProtocolVersion, Dialect::Erlang};
	}
	if (requestedVersion == styxe::_9P2000L::kProtocolVersion) {
		return NegotiatedVersion{styxe::_9P2000L::kProtocolVersion, Dialect::Linux};
	}
	if (requestedVersion.startsWith("9P2000.L+")) {  // Promises that are not known are left out of the answer
		auto const version = StringView{styxe::_9P2000L::kProtocolVersion};
		auto const isOrdered = asksForPromise(requestedVersion, "ordered");
		auto const tellsChanges = asksForPromise(requestedVersion, "changes");
		auto const announced = (isOrdered && tellsChanges) ? StringView{OrderedChangesVersion}
							 : isOrdered ? StringView{OrderedVersion}
							 : tellsChanges ? StringView{ChangesVersion} : version;
		return NegotiatedVersion{version, Dialect::Linux, announced, tellsChanges};
	}
	if (requestedVersion.startsWith(styxe::kProtocolVersion)) {
		return NegotiatedVersion{styxe::kProtocolVersion, Dialect::Base};
	}

	return none;
}


}  // namespace


void
apsio::impl::acknowledgeAtOnce([[maybe_unused]] asio::detail::socket_type socket) noexcept {
#if defined(__linux__)
	static bool const isLimited = [socket]() {  // The same for all connections
		int microseconds = 0;
		socklen_t size = sizeof(microseconds);
		return ::getsockopt(socket, IPPROTO_TCP, AckDelayOption, &microseconds, &size) == 0;
	}();
	if (!isLimited) {
		int const isQuick = 1;
		::setsockopt(socket, IPPROTO_TCP, TCP_QUICKACK, &isQuick, sizeof(isQuick));  // Without it, all is only slower
	}
#endif
}


int
apsio::impl::unacknowledgedSize([[maybe_unused]] asio::detail::socket_type socket) noexcept {
#if defined(__linux__)
	int size = 0;
	return ::ioctl(socket, SIOCOUTQ, &size) == 0 ? size : 0;
#else
	return 0;
#endif
}


namespace  {

/// Errno code of an error, for the dialects that report one. Errors that carry no errno are I/O errors.
uint32
errnoOf(Error const& error) noexcept {
	auto const value = error.value();
	return (error.domain() == SystemCategory && value > 0)
			? static_cast<uint32>(value)
			: static_cast<uint32>(GenericError::IO);
}



/// Outcome of a request that is answered.
struct SessionStateTransition {
	MemoryView						response{};	 //!< The one message to send: a view into the response buffer
	styxe::MessageHeader			responseHeader{};
	std::optional<SessionHandler>	newHandler{};  //!< The state to enter, or nothing to stay in the current one
	std::optional<styxe::Tag>		sendAfter{};  //!< The request that has to be answered first
	std::optional<FileWork>			work{};  //!< To be done instead of sending a response
	bool							isHeld{false};  //!< It is answered later on, @see NewsWait
};


using MaybeTransition = apsio::Result<SessionStateTransition>;

apsio::Result<SessionStateTransition>
unsupportedMessage() /*noexcept */{
	return makeError(GenericError::PERM, "unsupported");
}


/// Log text that a client sent: control characters must not let it forge log entries.
struct ClientText {
	StringView text;
};

std::ostream&
operator<< (std::ostream& ostr, ClientText const& value) {
	for (auto const c : value.text) {
		auto const isControl = static_cast<unsigned char>(c) < 0x20 || c == 0x7f;
		ostr << (isControl ? '?' : c);
	}
	return ostr;
}

/// Record who was, or was not, let in.
void
logAuthDecision(Auth::Claim const& claim, bool isAllowed) {
	std::clog << "Attach " << (isAllowed ? "allowed" : "denied")
			  << ": user '" << ClientText{claim.uname} << "' resource '" << ClientText{claim.resource} << '\'';
	if (claim.peer.user) {
		std::clog << " peer uid " << (*claim.peer.user).uid;
	}
	if (!claim.peer.certificateUser.empty()) {
		std::clog << " certificate of '" << ClientText{claim.peer.certificateUser} << '\'';
	}
	std::clog << '\n';
}


/// The uid of a request, unless the client chose not to give one.
Optional<uint32>
claimedUid(uint32 uid) noexcept {
	return uid == styxe::_9P2000U::kNonUid ? Optional<uint32>{none} : Optional<uint32>{uid};
}

/**
 * Put data of a file into an empty pipe, and what does not get there to the front of the space given.
 * @return Size of both parts together.
 */
FileWork::Outcome
readPiped(kasofs::SharedContent& content, uint64 offset, MutableMemoryView dest, PipedData& piped) {
	piped.isBroken	= true;	 // Until it is known what is in it
	auto maybeMoved = content.splice(offset, dest.size(), piped.input());
	if (!maybeMoved) {
		return maybeMoved.moveError();
	}

	auto const moved = (*maybeMoved).isSome() ? uint64{**maybeMoved} : uint64{0};
	piped.size		 = moved;
	piped.isBroken	 = false;
	if (moved == dest.size()) {
		return Ok(uint64{moved});
	}

	// This is the end of the file, or the pipe is full. An error can wait for the next read, if there is some data
	auto maybeRest = content.read(offset + moved, dest.slice(0, dest.size() - moved));
	if (!maybeRest && moved == 0) {
		return maybeRest.moveError();
	}

	return Ok(uint64{moved + (maybeRest ? *maybeRest : 0)});
}

}  // anonymous namespace


FileWork::Outcome
FileWork::run(bool isAbandoned) && noexcept {
	if (names) {  // Also when the client has left: it has asked for it
		names->run();
		return Ok(uint64{0});
	}

	// Drop this reference before posting completion, even if the driver throws.
	auto file = mv(content);
	if (!isAbandoned && file) {
		try {
			switch (reply) {
			case Reply::Read: return piped ? readPiped(*file, offset, dest, *piped) : file->read(offset, dest);
			case Reply::Write: return file->write(offset, data);
			case Reply::FSync: return file->sync().then([]() { return uint64{0}; });
			case Reply::Names: break;
			}
		} catch (...) {
			// A driver failure without an error code is an I/O error.
		}
	}

	return makeError(GenericError::IO, "file");
}


Optional<StringView>
SessionProtocolHandler::linkName(FidEntry entry) const noexcept {
	if (entry.isRoot()) {
		return StringView{"/"};
	}

	auto const maybeLink = _vfs.get().entryByLink(entry.parentId, entry.linkId);
	if (!maybeLink) {
		return none;
	}

	return (*maybeLink).name;
}


bool
SessionProtocolHandler::clunk(styxe::Fid fid) {
	auto const maybeEntry = entryByFid(fid);
	if (!maybeEntry) {
		return endAuth(fid);
	}

	auto const removes = isRemovedOnClunk(fid);
	forget(fid);

	if (removes) {
		if (auto const maybeName = linkName(*maybeEntry)) {
			vfs().unlink(user(), (*maybeEntry).parentId, *maybeName);
		}
	}

	return true;
}


void
SessionProtocolHandler::clunkAll() {
	while (!_fidToEntry.empty()) {
		auto const fid = _fidToEntry.begin()->first;
		if (runsOutOfMemory([&]() { clunk(fid); })) {
			forget(fid);  // Its file stays if it was to be removed. Others must not be locked out in any case
		}
	}
}


struct BaseRequestVisiter {
#define DECLARE(T) \
	MaybeTransition operator()(T const&) { return unsupportedMessage(); }

	// Base 9P2000 protocol
	DECLARE(styxe::Request::Version)
	DECLARE(styxe::Request::Auth)
	DECLARE(styxe::Request::Flush)
	DECLARE(styxe::Request::Attach)
	DECLARE(styxe::Request::Walk)
	DECLARE(styxe::Request::Open)
	DECLARE(styxe::Request::Create)
	DECLARE(styxe::Request::Read)
	DECLARE(styxe::Request::Write)
	DECLARE(styxe::Request::Clunk)
	DECLARE(styxe::Request::Remove)
	DECLARE(styxe::Request::Stat)
	DECLARE(styxe::Request::WStat)

	// Handlers for 9P2000.U extention
	DECLARE(styxe::_9P2000U::Request::Auth)
	DECLARE(styxe::_9P2000U::Request::Attach)
	DECLARE(styxe::_9P2000U::Request::Create)
	DECLARE(styxe::_9P2000U::Request::WStat)

	// Handlers for 9P2000.E extention
	DECLARE(styxe::_9P2000E::Request::Session)
	DECLARE(styxe::_9P2000E::Request::ShortRead)
	DECLARE(styxe::_9P2000E::Request::ShortWrite)

	// Handlers for 9P2000.L extention
	DECLARE(styxe::_9P2000L::Request::StatFS)
	DECLARE(styxe::_9P2000L::Request::LOpen)
	DECLARE(styxe::_9P2000L::Request::LCreate)
	DECLARE(styxe::_9P2000L::Request::Symlink)
	DECLARE(styxe::_9P2000L::Request::MkNode)
	DECLARE(styxe::_9P2000L::Request::Rename)
	DECLARE(styxe::_9P2000L::Request::ReadLink)
	DECLARE(styxe::_9P2000L::Request::GetAttr)
	DECLARE(styxe::_9P2000L::Request::SetAttr)
	DECLARE(styxe::_9P2000L::Request::XAttrWalk)
	DECLARE(styxe::_9P2000L::Request::XAttrCreate)
	DECLARE(styxe::_9P2000L::Request::ReadDir)
	DECLARE(styxe::_9P2000L::Request::FSync)
	DECLARE(styxe::_9P2000L::Request::Lock)
	DECLARE(styxe::_9P2000L::Request::GetLock)
	DECLARE(styxe::_9P2000L::Request::Link)
	DECLARE(styxe::_9P2000L::Request::MkDir)
	DECLARE(styxe::_9P2000L::Request::RenameAt)
	DECLARE(styxe::_9P2000L::Request::UnlinkAt)

#undef DECLARE
};


struct UnversionedRequestVisiter : public BaseRequestVisiter {
	using BaseRequestVisiter::operator();

	/// Negotiate a version and message size. This starts a new session: everything of an earlier one is dropped.
	MaybeTransition operator()(styxe::Request::Version const& req) {
		auto const messageSize = std::min(unversionedHandler.maxMessageSize, req.msize);
		auto const negotiated = selectProtocol(req.version);
		if (!negotiated || messageSize < Server::BaseConfig::MinMessageSize) {
			return refuseVersion(messageSize);
		}

		auto const [version, sessionDialect, announced, tellsChanges] = *negotiated;
		auto versionedParser = styxe::createRequestParser(version, messageSize - styxe::headerSize());
		if (!versionedParser) {
			return refuseVersion(messageSize);
		}

		// Propose selected version and switch parser for a versioned one.
		reply() << styxe::Response::Version{messageSize, announced};
		return transitTo<UnauthenticatedSessionHandler>(versionedParser.moveResult(), authPolicy,
														UnversionedSessionHandler{unversionedHandler.maxMessageSize},
														sessionDialect, tellsChanges);
	}

	/// The version or message size proposed is not supported: reply with 'unknown' and wait for another proposal.
	MaybeTransition
	refuseVersion(styxe::size_type messageSize) {
		reply() << styxe::Response::Version{messageSize, styxe::kUnknownProtocolVersion};
		if (reply().header().messageSize > messageSize) {  // Not even the refusal is what the client can receive
			return makeError(SystemErrors::MSGSIZE, "version");
		}

		return transitTo<UnversionedSessionHandler>(unversionedHandler.maxMessageSize);
	}


	/// Tag of the request.
	styxe::Tag tag() const noexcept { return _tag; }

	/// Writer of the response.
	styxe::ResponseWriter& reply() noexcept { return *_responseWriter; }

	/// Send the response written and stay in the current state.
	MaybeTransition
	responseOk() {
		auto maybeResponse = reply().finish();
		if (!maybeResponse) {
			return responseNAK(maybeResponse.getError());
		}

		return SessionStateTransition{.response = *maybeResponse, .responseHeader = reply().header()};
	}

	/// Send the response written and enter a new state. The state does not change if the response can not be written.
	template<typename NextState, typename...Args>
	MaybeTransition
	transitTo(Args&&...args) {
		auto maybeTransition = responseOk();
		if (maybeTransition) {
			(*maybeTransition).newHandler.emplace(std::in_place_type<NextState>, fwd<Args>(args)...);
		}

		return maybeTransition;
	}


	/**
	 * Reply with an error in the form of the session's dialect: a message, an errno code, or both. What was written of
	 * another response is dropped: a request gets one response. The session stays in its current state.
	 */
	MaybeTransition
	responseNAK(uint32 errorCode, StringView message) {
		if (auto rewound = _outputStream.position(_responseStart); !rewound) {
			return rewound.moveError();
		}
		_responseWriter.emplace(_outputStream, _tag);

		switch (dialect) {
		case Dialect::Linux:
			reply() << styxe::_9P2000L::Response::LError{errorCode};
			break;
		case Dialect::Unix:
			reply() << styxe::_9P2000U::Response::Error{{message}, errorCode};
			break;
		case Dialect::Base:
		case Dialect::Erlang:
			reply() << styxe::Response::Error{message};
			break;
		}

		auto maybeResponse = reply().finish();
		if (!maybeResponse) {  // Nothing can be said to the client: the connection is closed
			return maybeResponse.moveError();
		}

		return SessionStateTransition{.response = *maybeResponse, .responseHeader = reply().header()};
	}

	MaybeTransition
	responseNAK(StringView message) {
		return responseNAK(GenericError::IO, message);
	}

	MaybeTransition
	responseNAK(GenericError errCode, StringView message) {
		return responseNAK(static_cast<uint32>(errCode), message);
	}

	/// Largest data that fits into a response made of a 4-byte count and the data.
	size_t
	maxDataSize() const noexcept {
		return _outputStream.limit() - _responseStart - styxe::headerSize() - sizeof(uint32);
	}

	MaybeTransition
	responseNAK(Error const& err) {
		if (dialect == Dialect::Linux) {  // 9P2000.L sends only the error number, so skip formatting a message
			return responseNAK(errnoOf(err), {});
		}

		auto const domain = findErrorDomain(err.domain());
		if (domain) {
			auto const message = (*domain).message(err.value());
			return responseNAK(errnoOf(err), message.view());
		}

		// In case domain is not known: "<domain>: <tag>"
		constexpr auto const N = sizeof(AtomValue);
		char domainName[N + 1] = {0};
		atomToString(err.domain(), domainName);

		char message[128];
		auto writer = ByteWriter{wrapMemory(message)};
		auto const tag = err.tag();
		writer.write(wrapMemory(domainName, strlen(domainName)));
		writer.write(StringLiteral{": "}.view());
		writer.write(wrapMemory(tag.data(), std::min<size_t>(tag.size(), writer.remaining())));

		auto const written = writer.viewWritten();
		return responseNAK(errnoOf(err),
						   StringView{static_cast<char const*>(written.dataAddress()),
									  static_cast<StringView::size_type>(written.size())});
	}


	UnversionedRequestVisiter(styxe::Tag responseTag, ByteWriter& outputStream, UnversionedSessionHandler& handler,
							  Auth::Policy const& auth)
		: unversionedHandler{handler}
		, authPolicy{auth}
		, _outputStream{outputStream}
		, _responseStart{outputStream.position()}
		, _tag{responseTag}
		, _responseWriter{std::in_place, outputStream, responseTag} {}

	UnversionedSessionHandler&		unversionedHandler;
	Auth::Policy const&				authPolicy;
	Dialect							dialect{Dialect::Base};  //!< Until a version is negotiated, the base protocol

private:
	ByteWriter&							_outputStream;
	ByteWriter::size_type				_responseStart;
	styxe::Tag							_tag;
	std::optional<styxe::ResponseWriter>	_responseWriter;  //!< Replaced to start the response over
};


struct UnauthenticatedRequestVisiter: public UnversionedRequestVisiter {

	using UnversionedRequestVisiter::operator();

	MaybeTransition operator()(styxe::Request::Auth const& req) {
		return handleAuthRequest(req.afid, req.uname, none, req.aname);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Auth const& req) {
		return handleAuthRequest(req.afid, req.uname, claimedUid(req.n_uname), req.aname);
	}

	MaybeTransition operator()(styxe::Request::Attach const& req) {
		return handleAttachRequest(req.fid, req.afid, req.uname, none, req.aname);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Attach const& req) {
		return handleAttachRequest(req.fid, req.afid, req.uname, claimedUid(req.n_uname), req.aname);
	}


	/// Read what an authentication exchange has for the client.
	MaybeTransition operator()(styxe::Request::Read const& req) {
		auto* const exchange = _unauthenticatedHandler.findAuth(req.fid);
		if (!exchange) {
			return responseNAK("Not attached fid");
		}

		auto dataWriter = reply() << styxe::Response::Partial::Read{};
		MutableMemoryView dest = dataWriter.viewRemainder();
		auto const hadFailed = exchange->hasFailed();
		auto maybeRead = exchange->read(dest.slice(0, std::min<size_t>(req.count, maxDataSize())));
		if (!maybeRead) {
			countFailure(!hadFailed);
			return responseNAK(maybeRead.getError());
		}
		dataWriter.update(*maybeRead);

		return responseOk();
	}


	/// Write to an authentication exchange.
	MaybeTransition operator()(styxe::Request::Write const& req) {
		auto* const exchange = _unauthenticatedHandler.findAuth(req.fid);
		if (!exchange) {
			return responseNAK("Not attached fid");
		}

		auto const hadFailed = exchange->hasFailed();
		auto maybeWritten = exchange->write(req.data);
		if (!maybeWritten) {
			countFailure(!hadFailed);
			return responseNAK(maybeWritten.getError());
		}

		reply() << styxe::Response::Write{narrow_cast<styxe::size_type>(*maybeWritten)};
		return responseOk();
	}


	/// End an authentication exchange. Before attach there is nothing else to clunk, so other fids are ill-formed.
	MaybeTransition operator()(styxe::Request::Clunk const& req) {
		if (!_unauthenticatedHandler.endAuth(req.fid)) {
			return unsupportedMessage();
		}

		reply() << styxe::Response::Clunk{};
		return responseOk();
	}


	/**
	 * 9P2000.e session resumption. Sessions are not kept after their connection closes, so no key is known:
	 * the client authenticates and attaches anew, as the extension provides for.
	 */
	MaybeTransition operator()(styxe::_9P2000E::Request::Session const&) {
		return responseNAK(GenericError::NOENT, "session: unknown session key");
	}


	UnauthenticatedRequestVisiter(styxe::Tag responseTag,
								  ByteWriter& outputStream,
								  UnauthenticatedSessionHandler& handler,
								  Server& server,
								  Server::BaseConfig const& sessionConfig,
								  ClientRecord& client)
		: UnversionedRequestVisiter{responseTag, outputStream, handler, handler.authPolicy()}
		, config{sessionConfig}
		, _client{client}
		, _unauthenticatedHandler{handler}
		, _server{server}
		, _vfs{server.vfs()}
	{
		dialect = handler.dialect();
	}

protected:

	MaybeTransition
	handleAuthRequest(styxe::Fid afid, StringView uname, Optional<uint32> uid, StringView aname) {
		if (hasFailedTooOften()) {
			return makeError(GenericError::ACCES, "auth: too many failures");
		}

		if (afid == styxe::kNoFID || _unauthenticatedHandler.isAuthFid(afid)) {
			return responseNAK(GenericError::BADF, "auth: fid can not be used");
		}
		if (_unauthenticatedHandler.authFidCount() >= config.maxExchanges) {
			return responseNAK(GenericError::MFILE, "auth: too many exchanges");
		}

		auto const claim = Auth::Claim{uname, uid, aname, _client.peer};
		auto maybeName = makeString(uname);
		auto maybeResource = makeString(aname);
		if (!maybeName || !maybeResource) {
			return responseNAK(GenericError::NOMEM, "auth");
		}

		// Without an exchange, the client is to attach with NOFID for its afid.
		auto maybeExchange = _unauthenticatedHandler.findAuthStrategy(claim).begin(claim);
		if (!maybeExchange) {
			return responseNAK(maybeExchange.getError());
		}

		auto const expiresAt = config.authTimeout.count() == 0
				? AuthFile::Clock::time_point::max()
				: AuthFile::Clock::now() + config.authTimeout;
		_unauthenticatedHandler.beginAuth(afid, AuthFile{maybeName.moveResult(), uid, maybeResource.moveResult(),
														 maybeExchange.moveResult(),
														 {config.maxExchangeSize, expiresAt}});
		reply() << styxe::Response::Auth{authQid()};
		return responseOk();
	}

	bool
	hasFailedTooOften() const noexcept {
		return config.maxAuthFailures > 0 && _client.authFailures >= config.maxAuthFailures;
	}

	/// Count a failed attempt to authenticate, unless it was counted already.
	void
	countFailure(bool isNew) noexcept {
		if (isNew && _client.authFailures < std::numeric_limits<uint32>::max()) {
			_client.authFailures += 1;
		}
	}


	/// Directory at the given path from the root of the VFS: '/'-separated names, empty for the root itself.
	apsio::Result<kasofs::INode::Id>
	findTree(kasofs::User user, StringView path) {
		auto treeId = _vfs.rootId();
		StringView::size_type start = 0;
		while (start < path.size()) {
			auto end = start;
			while (end < path.size() && path[end] != '/') {
				end += 1;
			}

			auto const name = path.substring(start, end);
			start = end + 1;
			if (name.empty() || name.equals(".")) {  // Repeated or trailing separators
				continue;
			}

			StringView const segment[] = {name};
			auto maybeEntry = _vfs.walk(user, treeId, segment, [](kasofs::Entry, kasofs::INode const&) {});
			if (!maybeEntry) {
				return maybeEntry.moveError();
			}
			treeId = (*maybeEntry).nodeId;
		}

		auto const maybeNode = _vfs.nodeById(treeId);
		if (!maybeNode || !kasofs::isDirectory(*maybeNode)) {
			return makeError(GenericError::NOTDIR, "attach");
		}

		return Ok(treeId);
	}

	MaybeTransition
	handleAttachRequest(styxe::Fid fid, styxe::Fid afid, StringView uname, Optional<uint32> uid, StringView aname) {
		if (hasFailedTooOften()) {
			return makeError(GenericError::ACCES, "attach: too many failures");
		}

		if (fid == styxe::kNoFID || _unauthenticatedHandler.isAuthFid(fid)) {
			return responseNAK(GenericError::BADF, "attach: fid can not be used");
		}

		auto const claim = Auth::Claim{uname, uid, aname, _client.peer};
		auto* const exchange = _unauthenticatedHandler.findAuth(afid);
		auto const hadFailed = exchange && exchange->hasFailed();
		auto user = [&]() -> apsio::Result<kasofs::User> {
			if (afid == styxe::kNoFID) {
				return _unauthenticatedHandler.findAuthStrategy(claim).authenticate(claim);
			}
			if (!exchange) {
				return makeError(GenericError::ACCES, "attach");
			}
			return exchange->authenticate(uname, uid, aname);
		}();

		if (!user && user.getError() == makeError(GenericError::AGAIN, "attach")) {  // Nothing was decided
			return responseNAK(user.getError());
		}

		logAuthDecision(claim, user.isOk());
		if (!user) {  // Authentication failed / incomplete
			countFailure(!hadFailed);
			return responseNAK(GenericError::ACCES, "attach");
		}

		// The tree selected is the directory at the path 'aname' names, from the root of the VFS.
		auto maybeTree = findTree(*user, aname);
		if (!maybeTree) {
			return responseNAK(maybeTree.getError());
		}

		auto const treeId = *maybeTree;
		auto const maybeTreeNode = _vfs.nodeById(treeId);
		if (!maybeTreeNode) {
			return responseNAK(GenericError::NOENT, "attach");
		}

		reply() << styxe::Response::Attach{nodeToQid(treeId, *maybeTreeNode)};

		return transitTo<SessionProtocolHandler>(*user, _vfs, fid, treeId, _server.locks(), _server.changes(),
												 mv(_unauthenticatedHandler));
	}

protected:

	/// Whether there are other threads to wait for files.
	bool hasFileThreads() const noexcept { return static_cast<bool>(_server.workers().files); }

	Server::BaseConfig const&		config;

private:

	ClientRecord&					_client;

	UnauthenticatedSessionHandler&  _unauthenticatedHandler;
	Server&							_server;
	kasofs::Vfs&					_vfs;
};


/**
 * Handler for Styxe Request messages
 * It is to be used as a visiter of styxe::Request variant
 */
struct StyxeRequestVisiter;

/// A name that stays while an operation runs. Those of the VFS go when another session renames the file.
struct NameCopy {
	explicit NameCopy(StringView name)
		: _name{std::make_unique<std::string>(name.data(), name.size())}
	{}

	StringView view() const noexcept { return {_name->data(), static_cast<StringView::size_type>(_name->size())}; }

private:
	std::unique_ptr<std::string>	_name;  //!< Its characters do not move with this
};

/// Names work that ends with a response.
struct AnsweredWork : public NamesWork {
	/// Finish the operation, and write the response with a visitor made for that.
	virtual MaybeTransition finish(StyxeRequestVisiter& visiter) = 0;
};

/**
 * @tparam Then Writes the response: gets a visitor and the outcome. What it refers to must stay until then, such as the
 * request, but not the visitor that made it.
 * @tparam Ended Gets the outcome instead if the session has ended.
 */
template <typename T, typename Then, typename Ended>
struct NamesWorkOf final : public AnsweredWork {
	NamesWorkOf(kasofs::Vfs::Operation<T>&& operation, Then&& then, Ended&& ended)
		: _operation{mv(operation)}
		, _then{mv(then)}
		, _ended{mv(ended)}
	{}

	void run() noexcept override { _operation.run(); }

	MaybeTransition finish(StyxeRequestVisiter& visiter) override { return _then(visiter, mv(_operation).finish()); }

	void finishEnded() override { _ended(mv(_operation).finish()); }

private:
	kasofs::Vfs::Operation<T>	_operation;
	Then						_then;
	Ended						_ended;
};


struct StyxeRequestVisiter final : public UnauthenticatedRequestVisiter {

	using UnauthenticatedRequestVisiter::operator();

	MaybeTransition operator()(styxe::Request::Auth const& req) {
		return sessionHandler.entryByFid(req.afid)
				? responseNAK("Fid already in use")
				: UnauthenticatedRequestVisiter::operator()(req);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Auth const& req) {
		return sessionHandler.entryByFid(req.afid)
				? responseNAK("Fid already in use")
				: UnauthenticatedRequestVisiter::operator()(req);
	}

	/**
	 * Walk from 'fid' along the path and make 'newfid' name the file reached. If the walk fails part way, the
	 * response has the qids of the elements walked, and 'newfid' is not created; if the first element fails, the
	 * response is an error.
	 */
	MaybeTransition operator()(styxe::Request::Walk const& req) {
		auto const maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry) {
			return responseNAK("Not attached fid");
		}
		if (sessionHandler.changeFeed() && req.path.size() == 1 && ChangesName.equals(*req.path.begin())) {
			return walkToChanges(req.newfid);
		}

		if (sessionHandler.findOpened(req.fid)) {
			return responseNAK(GenericError::BADF, "walk: fid is open");
		}

		// The new fid may be the fid itself: then the fid is moved along the path.
		if (req.newfid != req.fid) {
			if (req.newfid == styxe::kNoFID || sessionHandler.isInUse(req.newfid)) {
				return responseNAK("Fid already in use");
			}
			if (sessionHandler.fidCount() >= config.maxFids) {
				return responseNAK(GenericError::MFILE, "walk: too many fids");
			}
		}

		if (req.path.size() > styxe::kMaxWalkElements) {
			return responseNAK(GenericError::INVAL, "walk: too many path elements");
		}

		if (req.path.empty()) {  // Requesting fid dup:
			if (req.newfid != req.fid) {
				sessionHandler.hashFid(req.newfid, *maybeEntry);
			}

			reply() << styxe::Response::Walk{};
			return responseOk();
		}

		styxe::Response::Walk resp{};
		auto walked = walkFrom(*maybeEntry, req.path, resp);
		if (!walked) {
			if (resp.qids.empty()) {  // Not even the first element could be walked
				return responseNAK(walked.getError());
			}

			reply() << resp;  // Partial walk: the client learns how far the path exists
			return responseOk();
		}

		sessionHandler.forget(req.newfid);  // When the fid itself is moved
		sessionHandler.hashFid(req.newfid, *walked);

		reply() << resp;
		return responseOk();
	}


	/// Make a fid stand for the news about changes. There is one for each session.
	MaybeTransition
	walkToChanges(styxe::Fid newfid) {
		if (newfid == styxe::kNoFID || sessionHandler.isInUse(newfid)) {
			return responseNAK("Fid already in use");
		}
		if (sessionHandler.hasChangesFid()) {
			return responseNAK(GenericError::BUSY, "walk: changes");
		}
		if (auto prepared = session.prepareNews(); !prepared) {
			return responseNAK(prepared.getError());
		}

		sessionHandler.setChangesFid(newfid);
		styxe::Response::Walk response{};
		static_cast<void>(response.qids.push_back(
			styxe::Qid{uint64{1} << 62, 0, std::to_underlying(styxe::QidType::FILE)}));  // As no node has
		reply() << response;
		return responseOk();
	}

	/// Read news. This is answered when there is some.
	MaybeTransition
	readChanges(styxe::Request::Read const& req) {
		if (req.count < ChangeFeed::MinRecordSize) {
			return responseNAK(GenericError::INVAL, "read: count too small for a change");
		}
		if (!session.awaitNews(tag(), req.count)) {
			return responseNAK(GenericError::BUSY, "read: changes");
		}

		auto held = SessionStateTransition{};
		held.isHeld = true;
		return held;
	}

	/// Send the response that was written after the read of news.
	MaybeTransition
	responseAfterNews() {
		auto maybeTransition = responseOk();
		if (auto const& wait = session.newsWait(); maybeTransition && wait) {
			(*maybeTransition).sendAfter = (*wait).tag;
		}
		return maybeTransition;
	}

	/**
	 * Do an operation that can wait for the disk, on another thread if there is one. The session reads no further request
	 * until that is done, as those are to find what this one leaves. @see NamesWorkOf
	 */
	template <typename T, typename Then, typename Ended>
	MaybeTransition
	whenDone(kasofs::Vfs::Operation<T>&& operation, Then then, Ended ended) {
		if (operation.isDone() || !hasFileThreads()) {
			operation.run();
			return then(*this, mv(operation).finish());
		}

		return SessionStateTransition{
			.work = FileWork{.reply = FileWork::Reply::Names,
							 .names = std::make_unique<NamesWorkOf<T, Then, Ended>>(mv(operation), mv(then), mv(ended))}};
	}

	template <typename T, typename Then>
	MaybeTransition
	whenDone(kasofs::Vfs::Operation<T>&& operation, Then then) {
		return whenDone(mv(operation), mv(then), [](kasofs::Result<T>&&) {});
	}

	/// Do an operation that has no result, @see whenDone. @tparam Response Sent if it succeeds.
	template <typename Response>
	MaybeTransition
	respondWhenDone(kasofs::Vfs::Operation<void>&& operation) {
		return whenDone(mv(operation), [](StyxeRequestVisiter& visiter, kasofs::Result<void>&& result) {
			if (!result) {
				return visiter.responseNAK(result.getError());
			}

			visiter.reply() << Response{};
			return visiter.responseOk();
		});
	}

	/**
	 * Open the file 'fid' names. With OTRUNC, the file is truncated first, which needs write permission.
	 * With ORCLOSE, the file is removed when the fid is clunked, which needs write permission to its directory.
	 * @tparam Response With the qid: the dialects have their own.
	 */
	template <typename Response>
	MaybeTransition
	openFid(styxe::Request::Open const& req) {
		auto maybeOk = requiresNode(req.fid, "open");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		if (sessionHandler.findOpened(req.fid)) {
			return responseNAK(GenericError::BADF, "open: fid is open");
		}

		auto const truncates = (req.mode.mode & styxe::OpenMode::TRUNC) != 0;
		auto const removesOnClunk = (req.mode.mode & styxe::OpenMode::RCLOSE) != 0;
		if (kasofs::isDirectory(node) && (truncates || removesOnClunk)) {
			return responseNAK(GenericError::ISDIR, "open: a directory can not be truncated or removed on close");
		}

		auto& vfs = sessionHandler.vfs();
		if (removesOnClunk) {
			auto const maybeParent = vfs.nodeById(entry.parentId);
			if (entry.isRoot() || !maybeParent || !vfs.userCan(user, *maybeParent, kasofs::Permissions::WRITE)) {
				return responseNAK(GenericError::PERM, "open: ORCLOSE");
			}
		}

		return whenDone(vfs.beginOpen(user, entry.nodeId, modeToOp(req.mode), truncates),
						[fid = req.fid, removesOnClunk](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::File>&& file) {
			return visiter.onOpened<Response>(fid, mv(file), removesOnClunk);
		});
	}

	/// Keep a file that was opened for a fid.
	template <typename Response>
	MaybeTransition
	onOpened(styxe::Fid fid, kasofs::Result<kasofs::File>&& maybeFile, bool removesOnClunk) {
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		auto const nodeId = maybeFile.unwrap().nodeId();
		auto const maybeStats = maybeFile.unwrap().stat();
		if (!maybeStats) {
			return responseNAK(maybeStats.getError());
		}

		sessionHandler.addOpened(fid, maybeFile.moveResult(), (*maybeStats).kind);
		if (removesOnClunk) {
			sessionHandler.removeOnClunk(fid);
		}

		reply() << Response{nodeToQid(nodeId, *maybeStats), 0};
		return responseOk();
	}

	MaybeTransition operator()(styxe::Request::Open const& req) { return openFid<styxe::Response::Open>(req); }


	MaybeTransition operator()(styxe::Request::Stat const& req) {
		auto maybeOk = requiresNode(req.fid, "stat");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto& vfs = sessionHandler.vfs();
		auto const& [entry, node, user] = *maybeOk;
		auto const maybeName = sessionHandler.linkName(entry);
		if (!maybeName && !sessionHandler.findOpened(req.fid)) {  // Another session removed the link
			return responseNAK(GenericError::NOENT, "stat");
		}

		auto const name = maybeName ? *maybeName : StringView{};  // An open file whose link was removed has no name
		auto nodeMeta = nodeStats(vfs, kasofs::Entry{name, entry.nodeId}, node, session.ownerNames());
		if (sessionHandler.dialect() == Dialect::Unix) {
			auto const extended = unixStats(nodeMeta, node);
			reply() << styxe::_9P2000U::Response::Stat{
								  narrow_cast<styxe::var_datum_size_type>(styxe::protocolSize(extended)),
								  extended};
			return responseOk();
		}

		auto const datumSize = styxe::protocolSize(nodeMeta);
		reply() << styxe::Response::Stat{
								  narrow_cast<styxe::var_datum_size_type>(datumSize),
								  nodeMeta};
		return responseOk();
	}


	/**
	 * A request that is worked on is not cancelled: it is answered, and after it the flush is. All others have been
	 * answered already, or never came.
	 */
	MaybeTransition operator()(styxe::Request::Flush const& req) {
		reply() << styxe::Response::Flush{};
		if (auto& wait = session.newsWait(); wait && (*wait).tag == req.oldtag) {
			(*wait).isOver = true;
			return responseAfterNews();
		}

		auto maybeTransition = responseOk();
		if (maybeTransition && session.isPending(req.oldtag)) {
			(*maybeTransition).sendAfter = req.oldtag;
		}
		return maybeTransition;
	}

	/// Reply to a request whose work is done. Data that was read is in the response's buffer already.
	MaybeTransition
	finish(FileWork::Reply kind, FileWork::Outcome&& outcome) {
		if (!outcome) {
			return responseNAK(outcome.getError());
		}

		switch (kind) {
		case FileWork::Reply::Read: {
			auto dataWriter = reply() << styxe::Response::Partial::Read{};
			dataWriter.update(*outcome);
		} break;
		case FileWork::Reply::Write:
			reply() << styxe::Response::Write{narrow_cast<styxe::size_type>(*outcome)};
			break;
		case FileWork::Reply::FSync:
			reply() << styxe::_9P2000L::Response::FSync{};
			break;
		case FileWork::Reply::Names:  // It writes its response itself
			return makeError(GenericError::IO, "response");
		}

		return responseOk();
	}

	/// Content of an open file for another thread, or a null pointer if this one has to do the work.
	kasofs::Result<std::shared_ptr<kasofs::SharedContent>>
	shareContent(kasofs::File& file, kasofs::Permissions op) {
		using Shared = std::shared_ptr<kasofs::SharedContent>;

		return hasFileThreads()
				? file.share(op)
				: kasofs::Result<Shared>{types::okTag, Shared{}};
	}


	MaybeTransition operator()(styxe::Request::Clunk const& req) {
		if (sessionHandler.isChangesFid(req.fid)) {
			sessionHandler.dropChangesFid();
			if (auto& wait = session.newsWait()) {
				(*wait).isOver = true;
			}

			reply() << styxe::Response::Clunk{};
			return responseAfterNews();
		}

		if (!sessionHandler.clunk(req.fid)) {
			return responseNAK("Not attached");
		}

		reply() << styxe::Response::Clunk{};
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Read const& req) {
		if (sessionHandler.isChangesFid(req.fid)) {
			return readChanges(req);
		}
		if (sessionHandler.isAuthFid(req.fid)) {
			return UnauthenticatedRequestVisiter::operator()(req);
		}

		auto const maybeOpened = sessionHandler.findOpened(req.fid);
		if (!maybeOpened || (*maybeOpened)->isDirectory()) {
			return readListing(req, maybeOpened ? &(*maybeOpened)->listing : nullptr);
		}

		// Case of 'regular' a file:
		auto& file = (*maybeOpened)->file;
		auto dataWriter = reply() << styxe::Response::Partial::Read{};
		auto dest = dataWriter.viewRemainder().slice(0, std::min<size_t>(req.count, maxDataSize()));

		auto isLarge = false;
		if (dest.size() >= AsyncSessionBase::MinPipedSize) {
			// Clients ask for more than small files have. A file that has data past its size is asked for all of it.
			auto const maybeSize = file.size();
			if (!maybeSize)
				return responseNAK(maybeSize.getError());
			auto const available = *maybeSize - std::min<uint64>(*maybeSize, req.offset);
			if (available > 0) {
				dest = dest.slice(0, std::min<uint64>(dest.size(), available));
			}
			isLarge = std::min<uint64>(dest.size(), available) >= AsyncSessionBase::MinPipedSize;

			if (auto maybePiped = session.takePipe(std::min<uint64>(dest.size(), available))) {
				auto maybeShared = shareContent(file, kasofs::Permissions::READ);
				if (!maybeShared)
					return responseNAK(maybeShared.getError());
				if (*maybeShared) {
					return SessionStateTransition{.work = FileWork{.reply	= FileWork::Reply::Read,
																   .content = maybeShared.moveResult(),
																   .offset	= req.offset,
																   .dest	= dest,
																   .piped	= mv(maybePiped)}};
				}
			}
		}

		if (!isLarge || !hasFileThreads()) {  // A large copy would delay all other clients
			auto maybeAtOnce = file.readAtOnce(req.offset, dest);
			if (!maybeAtOnce)
				return responseNAK(maybeAtOnce.getError());
			if (auto const& bytesRead = *maybeAtOnce) {
				dataWriter.update(*bytesRead);
				return responseOk();
			}
		}

		auto maybeContent = shareContent(file, kasofs::Permissions::READ);
		if (!maybeContent)
			return responseNAK(maybeContent.getError());
		if (*maybeContent) {
			return SessionStateTransition{.work = FileWork{.reply	= FileWork::Reply::Read,
														   .content = maybeContent.moveResult(),
														   .offset	= req.offset,
														   .dest	= dest}};
		}

		auto maybeOffset = file.seekRead(req.offset, kasofs::Filesystem::SeekDirection::FromStart);
		if (!maybeOffset)
			return responseNAK(maybeOffset.getError());

		auto maybeReader = file.read(dest);
		if (!maybeReader)
			return responseNAK(maybeReader.getError());
		dataWriter.update(*maybeReader);

		return responseOk();
	}


	/**
	 * Read a directory: whole stat records of its entries, as many as fit into 'count'.
	 * @param position How far the fid has read, or nullptr if it is not open. It saves going through the entries again
	 * that were read before: a client either goes on there, or starts from the beginning.
	 */
	MaybeTransition
	readListing(styxe::Request::Read const& req, SessionProtocolHandler::ListingPosition* position) {
		auto maybeOk = requiresNode(req.fid, "read");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, node, user] = *maybeOk;
		if (!kasofs::isDirectory(node)) {
			return responseNAK("not opened");
		}
		if (node.nLinks == 0) {
			return responseNAK(GenericError::NOENT, "read: directory was removed");
		}

		auto const start = (position && position->bytes == req.offset)
				? *position
				: SessionProtocolHandler::ListingPosition{};
		auto reached = start;
		auto& vfs = sessionHandler.vfs();
		auto dirWriter = styxe::DirListingWriter{reply(), req.count, req.offset - start.bytes};
		auto& names = session.ownerNames();  // Each record is encoded before the next one reuses the names

		auto isAll = true;
		auto maybeRead = vfs.readDirectory(user, fidEntry.nodeId, start.entry,
										   [&](kasofs::Entry const& entry, kasofs::INode const& entryNode,
											   uint64 next) {
			auto const stats = nodeStats(vfs, entry, entryNode, names);
			isAll = (sessionHandler.dialect() == Dialect::Unix)
					? dirWriter.encode(unixStats(stats, entryNode))
					: dirWriter.encode(stats);
			if (isAll) {
				reached = {start.bytes + dirWriter.bytesTraversed(), next};
			}
			return isAll;
		});
		if (!maybeRead) {
			return responseNAK(maybeRead.getError());
		}
		if (!isAll && dirWriter.bytesEncoded() == 0) {
			// No records at all would mean the end of the directory: tell the client that it is not
			return responseNAK(GenericError::INVAL, "read: bad offset, or count too small for the next entry");
		}

		if (position) {
			*position = reached;
		}
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Write const& req) {
		if (sessionHandler.isAuthFid(req.fid)) {
			return UnauthenticatedRequestVisiter::operator()(req);
		}

		auto const maybeOpened = sessionHandler.findOpened(req.fid);
		if (!maybeOpened) {
			auto const maybeOk = requiresNode(req.fid, "write");
			if (!maybeOk)
				return responseNAK(maybeOk.getError());

			return kasofs::isDirectory(std::get<kasofs::INode>(*maybeOk))
					? responseNAK(GenericError::ISDIR, "write")
					: responseNAK("not opened");
		}
		if ((*maybeOpened)->isDirectory()) {  // Writing directories prohibited
			return responseNAK(GenericError::ISDIR, "write");
		}

		// Case of a file:
		auto& file = (*maybeOpened)->file;
		auto maybeContent = shareContent(file, kasofs::Permissions::WRITE);
		if (!maybeContent)
			return responseNAK(maybeContent.getError());
		if (*maybeContent) {
			return SessionStateTransition{.work = FileWork{.reply	= FileWork::Reply::Write,
														   .content = maybeContent.moveResult(),
														   .offset	= req.offset,
														   .data	= req.data,
														   .written = file.nodeId()}};
		}

		auto maybeOffset = file.seekWrite(req.offset, kasofs::Filesystem::SeekDirection::FromStart);
		if (!maybeOffset)
			return responseNAK(maybeOffset.getError());

		auto bytesWritten = file.write(req.data);
		if (!bytesWritten) {
			return responseNAK(bytesWritten.getError());
		}

		reply() << styxe::Response::Write{narrow_cast<styxe::size_type>(*bytesWritten)};
		return responseOk();
	}


	/**
	 * Create a file or directory in the directory 'fid' names, open it, and make 'fid' name the new file.
	 * Directories are always created. In a mounted tree so are files. In memory, regular files are created only if the
	 * server is configured with a kind of node for them, as a VFS can hold files served by several drivers.
	 */
	template <typename Response>
	MaybeTransition
	createInFid(styxe::Request::Create const& req) {
		auto maybeOk = requiresNode(req.fid, "create");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, dirNode, user] = *maybeOk;
		if (!kasofs::isDirectory(dirNode)) {
			return responseNAK(GenericError::NOTDIR, "create");
		}

		if (sessionHandler.findOpened(req.fid)) {
			return responseNAK(GenericError::BADF, "create: fid is open");
		}

		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "create: invalid name");
		}

		auto const isDir	= (req.perm & std::to_underlying(styxe::DirMode::DIR)) != 0;
		auto const openMode = req.mode.mode;
		if (isDir && ((openMode & 0x03) != styxe::OpenMode::READ || (openMode & styxe::OpenMode::TRUNC) != 0)) {
			return responseNAK(GenericError::ISDIR, "create: a directory can only be opened for reading");
		}

		auto& vfs = sessionHandler.vfs();
		auto const dirId = fidEntry.nodeId;
		auto const isInTree = kasofs::Vfs::isInTree(dirId);
		auto const& newFileKind = config.newFileKind;
		if (!isDir && !isInTree && !newFileKind) {
			return responseNAK(GenericError::PERM, "create: server does not create files");
		}

		// The new node's permissions are limited by the directory's, as 9P requires. In memory, Vfs::mknode does it.
		// Linux clients have no such rule: they apply the umask of the process.
		auto perms = kasofs::FilePermissions{req.perm & 0777};
		if (isInTree && sessionHandler.dialect() != Dialect::Linux) {
			auto const limited = isDir ? 0777U : 0666U;
			perms.value &= ~limited | (dirNode.permissions.value & limited);
		}

		auto const created = NewFile{req.fid, dirId, req.name, modeToOp(req.mode),
									 (openMode & styxe::OpenMode::RCLOSE) != 0};
		if (isInTree && !isDir) {
			// If the session has ended, there is no fid any more to remove the file with
			auto onEnded = [&vfs, user, created](kasofs::Result<kasofs::File>&& maybeFile) {
				if (maybeFile && created.removesOnClunk) {
					vfs.unlink(user, created.dirId, created.name);
				}
			};
			return whenDone(vfs.beginCreateFile(dirId, req.name, user, perms, created.op),
							[created](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::File>&& maybeFile) {
				return visiter.onCreated<Response>(created, mv(maybeFile));
			}, mv(onEnded));
		}
		if (isDir) {
			return whenDone(vfs.beginCreateDirectory(dirId, req.name, user, perms),
							[created](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::INode::Id>&& maybeId) {
				return maybeId ? visiter.openCreated<Response>(created, *maybeId)
							   : visiter.responseNAK(maybeId.getError());
			});
		}

		auto const maybeId = vfs.mknode(dirId, req.name, (*newFileKind).fsId, (*newFileKind).nodeType, user, perms);
		return maybeId ? openCreated<Response>(created, *maybeId) : responseNAK(maybeId.getError());
	}

	/// What a create request asks for.
	struct NewFile {
		styxe::Fid			fid;
		kasofs::INode::Id	dirId;
		StringView			name;
		kasofs::Permissions	op;
		bool				removesOnClunk;
	};

	template <typename Response>
	MaybeTransition
	openCreated(NewFile const& created, kasofs::INode::Id id) {
		auto& vfs = sessionHandler.vfs();
		auto opened = vfs.open(sessionHandler.user(), id, created.op);
		if (!opened) {  // The file can not be opened as asked: do not leave it behind.
			vfs.unlink(sessionHandler.user(), created.dirId, created.name);
		}
		return onCreated<Response>(created, mv(opened));
	}

	/// Make the fid name the file that was created.
	template <typename Response>
	MaybeTransition
	onCreated(NewFile const& created, kasofs::Result<kasofs::File>&& maybeFile) {
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		auto& vfs = sessionHandler.vfs();
		auto const nodeId = maybeFile.unwrap().nodeId();
		auto const maybeStats = maybeFile.unwrap().stat();
		if (!maybeStats) {
			vfs.unlink(sessionHandler.user(), created.dirId, created.name);
			return responseNAK(maybeStats.getError());
		}

		auto const maybeLink = vfs.lookup(created.dirId, created.name);
		sessionHandler.forget(created.fid);
		sessionHandler.hashFid(created.fid, SessionProtocolHandler::FidEntry{
								   nodeId, created.dirId, maybeLink ? (*maybeLink).linkId : kasofs::NoLink});
		sessionHandler.addOpened(created.fid, maybeFile.moveResult(), (*maybeStats).kind);
		if (created.removesOnClunk) {  // The creator may remove what it created
			sessionHandler.removeOnClunk(created.fid);
		}

		reply() << Response{nodeToQid(nodeId, *maybeStats), 0};
		return responseOk();
	}

	MaybeTransition operator()(styxe::Request::Create const& req) { return createInFid<styxe::Response::Create>(req); }


	MaybeTransition operator()(styxe::Request::Remove const& req) {
		auto const maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry) {
			return responseNAK(GenericError::BADF, "remove");
		}

		auto const fidEntry = *maybeEntry;
		if (fidEntry.isRoot()) {  // The attached root has no directory to be removed from
			sessionHandler.forget(req.fid);
			return responseNAK(GenericError::PERM, "remove: root");
		}

		auto const maybeName = sessionHandler.linkName(fidEntry);
		if (!maybeName) {  // Another session removed the link
			sessionHandler.forget(req.fid);
			return responseNAK(GenericError::NOENT, "remove");
		}

		// Remove clunks the fid, even if the file could not be removed. The directory is held until the file is gone
		auto name = NameCopy{*maybeName};
		auto removal = sessionHandler.vfs().beginUnlink(sessionHandler.user(), fidEntry.parentId, name.view());
		return whenDone(mv(removal), [name = mv(name), fid = req.fid](StyxeRequestVisiter& visiter,
																	  kasofs::Result<void>&& result) {
			visiter.sessionHandler.forget(fid);
			if (!result) {
				return visiter.responseNAK(result.getError());
			}

			visiter.reply() << styxe::Response::Remove{};
			return visiter.responseOk();
		});
	}


	/**
	 * Change a file's name, length, permissions or modification time. Fields set to 9P's "don't touch" values
	 * are left alone. Owner, group and the fields that 9P does not allow to change can not be changed.
	 *
	 * Every check that can be made in advance is made before anything changes. Then the length is changed, as the
	 * file's driver may not support it, then the name, then the permissions and modification time.
	 */
	MaybeTransition operator()(styxe::Request::WStat const& req) {
		auto maybeOk = requiresNode(req.fid, "wstat");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, node, user] = *maybeOk;
		auto const& stat = req.stat;
		auto const nodeId = fidEntry.nodeId;

		if (!isDontTouch(stat.type) || !isDontTouch(stat.dev) || !isDontTouch(stat.qid) || !isDontTouch(stat.atime)
			|| !stat.uid.empty() || !stat.gid.empty() || !stat.muid.empty()) {
			return responseNAK(GenericError::PERM, "wstat: field can not be changed");
		}

		auto const isOwner = (user.uid == node.owner.uid);
		Optional<kasofs::FilePermissions> newPermissions;
		if (!isDontTouch(stat.mode)) {
			if (!isOwner) {
				return responseNAK(GenericError::PERM, "wstat: mode");
			}

			auto const isDir = (stat.mode & std::to_underlying(styxe::DirMode::DIR)) != 0;
			if (isDir != kasofs::isDirectory(node)) {
				return responseNAK(GenericError::INVAL, "wstat: directory bit can not be changed");
			}

			newPermissions = kasofs::FilePermissions{stat.mode & 0777};
		}

		Optional<uint32> newMtime;
		if (!isDontTouch(stat.mtime)) {
			if (!isOwner) {
				return responseNAK(GenericError::PERM, "wstat: mtime");
			}

			newMtime = stat.mtime;
		}

		// A new length needs write permission to the file: open it to check.
		auto& vfs = sessionHandler.vfs();
		auto const resizes = !isDontTouch(stat.length) && stat.length != node.dataSize;
		Optional<kasofs::File> fileToResize;
		if (resizes) {
			if (kasofs::isDirectory(node)) {
				return responseNAK(GenericError::ISDIR, "wstat: length of a directory");
			}

			auto maybeFile = vfs.open(user, nodeId, kasofs::Permissions::WRITE);
			if (!maybeFile) {
				return responseNAK(maybeFile.getError());
			}
			fileToResize = maybeFile.moveResult();
		}

		// A new name needs write permission to the directory and a name that is free.
		Optional<StringView> oldName;
		if (!stat.name.empty()) {
			if (fidEntry.isRoot()) {
				if (!stat.name.equals("/")) {
					return responseNAK(GenericError::PERM, "wstat: root can not be renamed");
				}
			} else {
				auto const maybeName = sessionHandler.linkName(fidEntry);
				if (!maybeName) {  // Another session removed the link
					return responseNAK(GenericError::NOENT, "wstat");
				}

				if (!stat.name.equals(*maybeName)) {
					if (!isValidName(stat.name)) {
						return responseNAK(GenericError::INVAL, "wstat: invalid name");
					}

					auto const maybeDir = vfs.nodeById(fidEntry.parentId);
					if (!maybeDir || !vfs.userCan(user, *maybeDir, kasofs::Permissions::WRITE)) {
						return responseNAK(GenericError::PERM, "wstat: rename");
					}

					if (vfs.lookup(fidEntry.parentId, stat.name)) {
						return responseNAK(GenericError::EXIST, "wstat: rename");
					}

					oldName = *maybeName;
				}
			}
		}

		if (fileToResize) {
			auto resized = (*fileToResize).truncate(stat.length);
			if (!resized) {
				return responseNAK(resized.getError());
			}
		}

		if (oldName) {
			auto renamed = vfs.rename(user, fidEntry.parentId, *oldName, stat.name);
			if (!renamed) {
				return responseNAK(renamed.getError());
			}
		}

		if (newPermissions || newMtime) {
			// The node as it is now: resizing changed its size and version
			auto maybeNode = vfs.nodeById(nodeId);
			if (!maybeNode) {
				return responseNAK(GenericError::NOENT, "wstat");
			}

			auto updated = *maybeNode;
			if (newPermissions) updated.permissions = *newPermissions;
			if (newMtime) updated.mtime = *newMtime;

			auto result = vfs.updateNode(nodeId, updated);
			if (!result) {
				return responseNAK(result.getError());
			}
		}

		reply() << styxe::Response::WStat{};
		return responseOk();
	}


	/// 9P2000.u create: special files, which the extension string describes, are not served.
	MaybeTransition operator()(styxe::_9P2000U::Request::Create const& req) {
		constexpr auto SpecialFile =
			std::to_underlying(styxe::DirMode::SYMLINK) | std::to_underlying(styxe::DirMode::DEVICE) |
			std::to_underlying(styxe::DirMode::NAMEDPIPE) | std::to_underlying(styxe::DirMode::SOCKET);
		if ((req.perm & SpecialFile) != 0 || !req.extension.empty()) {
			return responseNAK(GenericError::PERM, "create: special files are not supported");
		}

		return (*this)(static_cast<styxe::Request::Create const&>(req));
	}

	/// 9P2000.u wstat: numeric owner ids can not be changed, like the owner names.
	MaybeTransition operator()(styxe::_9P2000U::Request::WStat const& req) {
		auto const& stat = req.stat;
		if (!isDontTouch(stat.n_uid) || !isDontTouch(stat.n_gid) || !isDontTouch(stat.n_muid)
			|| !stat.extension.empty()) {
			return responseNAK(GenericError::PERM, "wstat: field can not be changed");
		}

		return (*this)(styxe::Request::WStat{req.fid, static_cast<styxe::Stat const&>(stat)});
	}


	/**
	 * Walk from a fid's file along a path. The qids of the elements walked are recorded in 'walked', also when
	 * the walk fails part way. '..' of the attached tree's root is the root: a client can not leave its tree.
	 */
	template <typename Path>
	apsio::Result<SessionProtocolHandler::FidEntry>
	walkFrom(SessionProtocolHandler::FidEntry from, Path const& path, styxe::Response::Walk& walked) {
		auto& vfs = sessionHandler.vfs();
		auto const user = sessionHandler.user();
		auto const treeId = sessionHandler.treeId();
		auto parentId = from.parentId;
		auto currentId = from.nodeId;
		auto linkId = from.linkId;

		InplaceVector<StringView, styxe::kMaxWalkElements> names;
		for (auto name : path) {
			if (!names.push_back(name)) {
				return makeError(GenericError::INVAL, "walk: too many path elements");
			}
		}

		auto const addQid = [&walked](kasofs::INode::Id id, kasofs::INode const& node) {
			static_cast<void>(walked.qids.push_back(nodeToQid(id, node)));
		};
		auto const isParent = [](StringView name) { return kasofs::Vfs::kParentDir.equals(name); };
		auto const* const end = names.end();
		for (auto const* next = names.begin(); next != end;) {
			if (!isParent(*next)) {  // Walk down as far as possible at once: each walk looks at the node it starts from
				auto const* const last = std::find_if(next, end, isParent);
				auto step = vfs.walk(user, currentId, arrayView(next, static_cast<size_t>(last - next)),
									 [&](kasofs::Entry const& entry, kasofs::INode const& node) {
					if (!kasofs::Vfs::kThisDir.equals(entry.name)) {
						parentId = currentId;
						linkId = entry.linkId;
					}
					currentId = entry.nodeId;
					addQid(currentId, node);
				});
				if (!step) {
					return step.moveError();
				}
				next = last;
				continue;
			}

			++next;
			if (currentId == treeId) {
				auto const maybeNode = vfs.nodeById(currentId);
				if (!maybeNode) {
					return makeError(GenericError::NOENT, "walk");
				}
				addQid(currentId, *maybeNode);
				parentId = currentId;
				linkId = kasofs::NoLink;
				continue;
			}

			StringView const parent[] = {kasofs::Vfs::kParentDir};
			auto step = vfs.walk(user, currentId, parent, [&](kasofs::Entry const& entry, kasofs::INode const& node) {
				currentId = entry.nodeId;
				addQid(currentId, node);
			});
			if (!step) {
				return step.moveError();
			}

			// The parent of a directory is where it is linked from
			parentId = (currentId == treeId)
					? treeId
					: vfs.parentOf(currentId).orElse(currentId);
			auto const maybeLink = vfs.entryOf(parentId, currentId);  // The one link to the directory
			linkId = maybeLink ? (*maybeLink).linkId : kasofs::NoLink;
		}

		return Ok(SessionProtocolHandler::FidEntry{currentId, parentId, linkId});
	}


	/// Walk from 'fid' along the path and open the file reached: the walk and open of 9P2000.e short IO.
	apsio::Result<kasofs::File>
	walkAndOpen(styxe::Fid fid, styxe::WalkPath const& path, kasofs::Permissions op) {
		auto const maybeEntry = sessionHandler.entryByFid(fid);
		if (!maybeEntry) {
			return makeError(GenericError::BADF, "short IO: not attached fid");
		}

		styxe::Response::Walk walked{};
		auto maybeTarget = walkFrom(*maybeEntry, path, walked);
		if (!maybeTarget) {
			return maybeTarget.moveError();
		}

		auto const maybeNode = sessionHandler.vfs().nodeById((*maybeTarget).nodeId);
		if (!maybeNode) {
			return makeError(GenericError::NOENT, "short IO");
		}
		if (kasofs::isDirectory(*maybeNode)) {
			return makeError(GenericError::ISDIR, "short IO");
		}

		return sessionHandler.vfs().open(sessionHandler.user(), (*maybeTarget).nodeId, op);
	}


	/// 9P2000.e short read: walk to a file, open it, and read it whole into the response.
	MaybeTransition operator()(styxe::_9P2000E::Request::ShortRead const& req) {
		auto maybeFile = walkAndOpen(req.fid, req.path, kasofs::Permissions::READ);
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		// The whole file must fit into one response, after the message header and the data's 4-byte count.
		auto const capacity = std::min<size_t>(MaxShortReadSize, maxDataSize());
		byte data[MaxShortReadSize + 1];
		auto dest = wrapMemory(data, capacity + 1);  // One byte more tells a file that does not fit

		auto& file = *maybeFile;
		size_t bytesRead = 0;
		while (bytesRead < dest.size()) {
			auto maybeRead = file.read(dest.slice(bytesRead, dest.size()));
			if (!maybeRead) {
				return responseNAK(maybeRead.getError());
			}
			if (*maybeRead == 0) {  // End of the file
				break;
			}
			bytesRead += *maybeRead;
		}

		if (bytesRead > capacity) {
			return responseNAK(GenericError::FBIG, "short read: file does not fit into a message");
		}

		reply() << styxe::_9P2000E::Response::ShortRead{wrapMemory(data, bytesRead)};
		return responseOk();
	}


	/// 9P2000.e short write: walk to a file, open it truncated, and write the data.
	MaybeTransition operator()(styxe::_9P2000E::Request::ShortWrite const& req) {
		auto maybeFile = walkAndOpen(req.fid, req.path, kasofs::Permissions::WRITE);
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		auto& file = *maybeFile;
		auto truncated = file.truncate(0);
		if (!truncated) {
			return responseNAK(truncated.getError());
		}

		auto written = file.write(req.data);
		if (!written) {
			return responseNAK(written.getError());
		}

		reply() << styxe::_9P2000E::Response::ShortWrite{narrow_cast<styxe::size_type>(*written)};
		return responseOk();
	}


	//------------------------------------------------------------------------------------------------------------------
	// 9P2000.L: Linux file operations. Walk, read, write, clunk, remove and flush are the base protocol's.
	//------------------------------------------------------------------------------------------------------------------

	MaybeTransition operator()(styxe::_9P2000L::Request::LOpen const& req) {
		return openFid<styxe::_9P2000L::Response::LOpen>(styxe::Request::Open{req.fid, openModeOf(req.flags)});
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::LCreate const& req) {
		return createInFid<styxe::_9P2000L::Response::LCreate>(
				styxe::Request::Create{req.fid, req.name, req.mode & 0777, openModeOf(req.flags)});
	}

	/// Create a directory. Unlike create, the fid keeps naming the parent directory.
	MaybeTransition operator()(styxe::_9P2000L::Request::MkDir const& req) {
		auto maybeOk = requiresNode(req.dfid, "mkdir");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [dirEntry, dirNode, user] = *maybeOk;
		if (!kasofs::isDirectory(dirNode)) {
			return responseNAK(GenericError::NOTDIR, "mkdir");
		}
		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "mkdir: invalid name");
		}

		return whenDone(sessionHandler.vfs().beginCreateDirectory(dirEntry.nodeId, req.name, user,
																  kasofs::FilePermissions{req.mode & 0777}),
						[](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::INode::Id>&& maybeId) {
			return visiter.onNodeCreated<styxe::_9P2000L::Response::MkDir>(mv(maybeId));
		});
	}

	/// Tell the client the qid of a node that was created and not opened.
	template <typename Response>
	MaybeTransition
	onNodeCreated(kasofs::Result<kasofs::INode::Id>&& maybeId) {
		if (!maybeId) {
			return responseNAK(maybeId.getError());
		}

		auto const maybeNode = sessionHandler.vfs().nodeById(*maybeId);
		if (!maybeNode) {
			return responseNAK(GenericError::IO, "create");
		}

		reply() << Response{nodeToQid(*maybeId, *maybeNode)};
		return responseOk();
	}

	/**
	 * If the client is told of changes, all that are known until now are sent before this is answered. A file is watched
	 * before its attributes are read, so that no change is missed in between.
	 */
	MaybeTransition operator()(styxe::_9P2000L::Request::GetAttr const& req) {
		auto* const feed = sessionHandler.changeFeed();
		auto isWatched = false;
		if (feed) {
			feed->takeChanges();
			if (auto const maybeWatched = sessionHandler.entryByFid(req.fid);
				maybeWatched && (req.request_mask & WatchAttribute) != 0) {
				isWatched = feed->watch(req.fid, (*maybeWatched).nodeId);
			}
		}

		auto maybeOk = requiresNode(req.fid, "getattr");
		if (!maybeOk) {
			if (isWatched) {
				feed->unwatch(req.fid);
			}
			return responseNAK(maybeOk.getError());
		}

		auto [entry, node, user] = *maybeOk;
		styxe::_9P2000L::Response::GetAttr attr{};
		attr.qid = nodeToQid(entry.nodeId, node);
		attr.valid = styxe::_9P2000L::AttributesMask::GET_BASIC | (isWatched ? WatchAttribute : 0);
		attr.mode = Linux::fileType(node.kind) | (node.permissions.value & 0777);
		attr.uid = node.owner.uid;
		attr.gid = node.owner.gid;
		attr.nlink = node.nLinks;
		attr.size = node.dataSize;
		attr.blksize = Linux::BlockSize;
		attr.blocks = (node.dataSize + 511) / 512;
		attr.atime_sec = node.atime;
		attr.mtime_sec = node.mtime;
		attr.atime_nsec = node.atimeNsec;
		attr.mtime_nsec = node.mtimeNsec;
		attr.ctime_sec = node.mtime;  // Status changes are not tracked
		attr.ctime_nsec = node.mtimeNsec;
		if (isWatched) {
			feed->setQid(entry.nodeId, attr.qid);
		}

		reply() << attr;
		return (feed && feed->hasNews()) ? responseAfterNews() : responseOk();
	}

	/**
	 * Change a file's permissions, size or times. Owner and group can not be changed. Every check that can be made
	 * in advance is made before anything changes, then the size is changed, then the rest.
	 */
	MaybeTransition operator()(styxe::_9P2000L::Request::SetAttr const& req) {
		using Mask = styxe::_9P2000L::SetAttributesMaks;
		auto maybeOk = requiresNode(req.fid, "setattr");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		auto const sets = [&req](uint32 bit) { return (req.valid & bit) != 0; };
		if ((sets(Mask::SET_UID) && req.uid != node.owner.uid) || (sets(Mask::SET_GID) && req.gid != node.owner.gid)) {
			return responseNAK(GenericError::PERM, "setattr: owner can not be changed");
		}

		auto const isOwner = (user.uid == node.owner.uid);
		auto const changesTimes = sets(Mask::SET_ATIME) || sets(Mask::SET_MTIME);
		auto const setsGivenTimes = sets(Mask::SET_ATIME_SET) || sets(Mask::SET_MTIME_SET);
		if ((sets(Mask::SET_MODE) || (changesTimes && setsGivenTimes)) && !isOwner) {
			return responseNAK(GenericError::PERM, "setattr");
		}
		// Touch needs write
		if (changesTimes && !isOwner && !sessionHandler.vfs().userCan(user, node, kasofs::Permissions::WRITE)) {
			return responseNAK(GenericError::ACCES, "setattr: times");
		}

		auto& vfs = sessionHandler.vfs();
		if (sets(Mask::SET_SIZE) && req.size != node.dataSize) {
			if (kasofs::isDirectory(node)) {
				return responseNAK(GenericError::ISDIR, "setattr: size");
			}

			// A file that was unlinked can not be opened anew, but it can be resized through the fid that has it open.
			auto const maybeOpened = sessionHandler.findOpened(req.fid);
			auto resized = (node.nLinks == 0 && maybeOpened)
					? (*maybeOpened)->file.truncate(req.size)
					: vfs.open(user, entry.nodeId, kasofs::Permissions::WRITE)
							.then([&req](kasofs::File&& file) { return file.truncate(req.size); });
			if (!resized) {
				return responseNAK(resized.getError());
			}
		}

		if (sets(Mask::SET_MODE) || changesTimes) {
			auto maybeNow = requiresNode(req.fid, "setattr");  // As it is now: resizing changed it
			if (!maybeNow) {
				return responseNAK(maybeNow.getError());
			}

			auto updated = std::get<kasofs::INode>(*maybeNow);
			auto const now = std::chrono::system_clock::now().time_since_epoch();
			auto const nowSec = std::chrono::duration_cast<std::chrono::seconds>(now);
			auto const nowNsec = std::chrono::duration_cast<std::chrono::nanoseconds>(now - nowSec);
			if (sets(Mask::SET_MODE)) updated.permissions = kasofs::FilePermissions{req.mode & 0777};
			if (sets(Mask::SET_ATIME)) {
				auto const isGiven = sets(Mask::SET_ATIME_SET);
				updated.atime = static_cast<uint32>(isGiven ? req.atime_sec : static_cast<uint64>(nowSec.count()));
				updated.atimeNsec = static_cast<uint32>(isGiven ? req.atime_nsec : static_cast<uint64>(nowNsec.count()));
			}
			if (sets(Mask::SET_MTIME)) {
				auto const isGiven = sets(Mask::SET_MTIME_SET);
				updated.mtime = static_cast<uint32>(isGiven ? req.mtime_sec : static_cast<uint64>(nowSec.count()));
				updated.mtimeNsec = static_cast<uint32>(isGiven ? req.mtime_nsec : static_cast<uint64>(nowNsec.count()));
			}

			auto result = vfs.updateNode(entry.nodeId, updated);
			if (!result) {
				return responseNAK(result.getError());
			}
		}

		reply() << styxe::_9P2000L::Response::SetAttr{};
		return responseOk();
	}

	/// Directory entries from the offset, which an earlier response gave with an entry, as many as fit into 'count'.
	MaybeTransition operator()(styxe::_9P2000L::Request::ReadDir const& req) {
		auto maybeOk = requiresNode(req.fid, "readdir");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		if (!kasofs::isDirectory(node)) {
			return responseNAK(GenericError::NOTDIR, "readdir");
		}
		if (node.nLinks == 0) {
			return responseNAK(GenericError::NOENT, "readdir: directory was removed");
		}

		auto& vfs = sessionHandler.vfs();
		// Entries are encoded into a buffer that fits the response: the data's count takes 4 bytes.
		byte buffer[MaxListingSize];
		auto const limit = std::min<size_t>({sizeof(buffer), req.count, maxDataSize()});
		auto dataWriter = ByteWriter{wrapMemory(buffer, limit)};
		auto encoder = styxe::Encoder{dataWriter};

		// The kind and the identity of a file are enough: only the version in its qid would need more
		auto isAll = true;
		auto maybeRead = vfs.readDirectory(user, entry.nodeId, req.offset,
										   [&](kasofs::Entry const& dirEntry, kasofs::INode const& dirNode, uint64 next) {
			auto qid = nodeToQid(dirEntry.nodeId, dirNode);
			qid.version = 0;
			auto const record = styxe::_9P2000L::DirEntry{
					qid,
					next,
					static_cast<byte>(Linux::fileType(dirNode.kind) >> 12),  // As IFTODT(3) does
					dirEntry.name};
			auto const recordSize = 13 + sizeof(uint64) + sizeof(byte) + sizeof(uint16) + dirEntry.name.size();
			isAll = (dataWriter.remaining() >= recordSize);
			if (isAll) {
				encoder << record;
			}
			return isAll;
		}, kasofs::EntryDetail::Kind);
		if (!maybeRead) {
			return responseNAK(maybeRead.getError());
		}
		if (!isAll && dataWriter.position() == 0) {  // No entries at all would mean the end of the directory
			return responseNAK(GenericError::INVAL, "readdir: count too small for the next entry");
		}

		reply() << styxe::_9P2000L::Response::ReadDir{dataWriter.viewWritten()};
		return responseOk();
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::StatFS const& req) {
		auto maybeOk = requiresNode(req.fid, "statfs");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		styxe::_9P2000L::Response::StatFS stats{};
		stats.type = Linux::V9fsMagic;
		stats.bsize = Linux::BlockSize;
		stats.files = sessionHandler.vfs().size();
		if (auto const maybeSpace = sessionHandler.vfs().space(std::get<0>(*maybeOk).nodeId)) {
			auto const& space = *maybeSpace;
			stats.bsize = narrow_cast<uint32>(space.blockSize);
			stats.blocks = space.blocks;
			stats.bfree = space.freeBlocks;
			stats.bavail = space.availableBlocks;
			stats.files = space.files;
			stats.ffree = space.freeFiles;
		}
		stats.namelen = Linux::MaxNameLength;

		reply() << stats;
		return responseOk();
	}

	/// Make a file's data durable. Only the file's driver can promise that: without its support, this is an error.
	MaybeTransition operator()(styxe::_9P2000L::Request::FSync const& req) {
		auto const maybeOpened = sessionHandler.findOpened(req.fid);
		if (!maybeOpened) {
			return responseNAK(GenericError::BADF, "fsync: not opened");
		}

		auto& file = (*maybeOpened)->file;
		auto maybeContent = shareContent(file, file.mode());
		if (!maybeContent) {
			return responseNAK(maybeContent.getError());
		}
		if (*maybeContent) {
			return SessionStateTransition{
				.work = FileWork{.reply = FileWork::Reply::FSync, .content = maybeContent.moveResult()}};
		}

		auto synced = file.sync();
		if (!synced) {
			return responseNAK(synced.getError());
		}

		reply() << styxe::_9P2000L::Response::FSync{};
		return responseOk();
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::UnlinkAt const& req) {
		auto maybeOk = requiresNode(req.dfid, "unlinkat");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [dirEntry, dirNode, user] = *maybeOk;
		auto& vfs = sessionHandler.vfs();
		auto const maybeEntry = vfs.lookup(dirEntry.nodeId, req.name);
		if (!maybeEntry) {
			return responseNAK(GenericError::NOENT, "unlinkat");
		}

		auto const maybeNode = vfs.nodeById((*maybeEntry).nodeId);
		auto const isDir = maybeNode && kasofs::isDirectory(*maybeNode);
		auto const removesDirectory = (req.flags & Linux::RemoveDirectory) != 0;
		if (removesDirectory && !isDir) {
			return responseNAK(GenericError::NOTDIR, "unlinkat");
		}
		if (!removesDirectory && isDir) {
			return responseNAK(GenericError::ISDIR, "unlinkat");
		}

		return respondWhenDone<styxe::_9P2000L::Response::UnlinkAt>(vfs.beginUnlink(user, dirEntry.nodeId, req.name));
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::RenameAt const& req) {
		auto maybeOldDir = requiresNode(req.olddirfid, "renameat");
		if (!maybeOldDir)
			return responseNAK(maybeOldDir.getError());
		auto maybeNewDir = requiresNode(req.newdirfid, "renameat");
		if (!maybeNewDir)
			return responseNAK(maybeNewDir.getError());

		auto const oldDirId = std::get<0>(*maybeOldDir).nodeId;
		auto const newDirId = std::get<0>(*maybeNewDir).nodeId;
		return respondWhenDone<styxe::_9P2000L::Response::RenameAt>(
				beginRename(std::get<2>(*maybeOldDir), oldDirId, req.oldname, newDirId, req.newname));
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::Rename const& req) {
		auto maybeOk = requiresNode(req.fid, "rename");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());
		auto maybeNewDir = requiresNode(req.dfid, "rename");
		if (!maybeNewDir)
			return responseNAK(maybeNewDir.getError());

		auto [entry, node, user] = *maybeOk;
		if (entry.isRoot()) {
			return responseNAK(GenericError::PERM, "rename: root");
		}

		auto const maybeName = sessionHandler.linkName(entry);
		if (!maybeName) {
			return responseNAK(GenericError::NOENT, "rename");
		}

		auto oldName = NameCopy{*maybeName};
		auto renaming = beginRename(user, entry.parentId, oldName.view(), std::get<0>(*maybeNewDir).nodeId, req.name);
		return whenDone(mv(renaming), [oldName = mv(oldName)](StyxeRequestVisiter& visiter, kasofs::Result<void>&& result) {
			if (!result) {
				return visiter.responseNAK(result.getError());
			}

			visiter.reply() << styxe::_9P2000L::Response::Rename{};
			return visiter.responseOk();
		});
	}

	/// Hard link to a file. Directories can not be linked: a directory has one parent.
	MaybeTransition operator()(styxe::_9P2000L::Request::Link const& req) {
		auto maybeDir = requiresNode(req.dfid, "link");
		if (!maybeDir)
			return responseNAK(maybeDir.getError());
		auto maybeTarget = requiresNode(req.fid, "link");
		if (!maybeTarget)
			return responseNAK(maybeTarget.getError());

		auto [dirEntry, dirNode, user] = *maybeDir;
		auto const& [targetEntry, targetNode, targetUser] = *maybeTarget;
		if (kasofs::isDirectory(targetNode)) {
			return responseNAK(GenericError::PERM, "link: directory");
		}
		if (targetNode.nLinks == 0) {  // Still open, but no longer in the tree
			return responseNAK(GenericError::NOENT, "link");
		}
		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "link: invalid name");
		}

		return respondWhenDone<styxe::_9P2000L::Response::Link>(
				sessionHandler.vfs().beginLink(user, req.name, dirEntry.nodeId, targetEntry.nodeId));
	}

	/**
	 * Advisory byte-range locks, @see LockTable. A request never waits: a lock that another process holds is reported
	 * as blocked, and the client asks again. Locks are released with the fid they were taken through.
	 */
	MaybeTransition operator()(styxe::_9P2000L::Request::Lock const& req) {
		using styxe::_9P2000L::LockStatus;
		using styxe::_9P2000L::LockType;

		auto maybeLock = lockOf(req, "lock");
		if (!maybeLock) {
			return responseNAK(maybeLock.getError());
		}

		auto& locks = sessionHandler.locks();
		auto const& lock = *maybeLock;
		if (req.type == LockType::Unlock) {
			auto released = locks.release(lock.nodeId, lock.range, lock.owner, config.maxLocks);
			if (!released) {
				return responseNAK(released.getError());
			}

			reply() << styxe::_9P2000L::Response::Lock{LockStatus::SUCCESS};
			return responseOk();
		}

		auto const maybeAcquired = locks.acquire(mv(*maybeLock), config.maxLocks);
		if (!maybeAcquired) {
			return responseNAK(maybeAcquired.getError());
		}

		reply() << styxe::_9P2000L::Response::Lock{*maybeAcquired ? LockStatus::SUCCESS : LockStatus::BLOCKED};
		return responseOk();
	}

	/// Tell which lock, if any, keeps the given one from being taken.
	MaybeTransition operator()(styxe::_9P2000L::Request::GetLock const& req) {
		using styxe::_9P2000L::LockType;

		auto maybeLock = lockOf(req, "getlock");
		if (!maybeLock) {
			return responseNAK(maybeLock.getError());
		}

		if (auto const* held = sessionHandler.locks().findConflict(*maybeLock)) {
			auto const range = held->range;
			auto const isToEndOfFile = (range.last == std::numeric_limits<uint64>::max());
			auto const& clientId = held->owner.clientId;
			reply() << styxe::_9P2000L::Response::GetLock{
					held->isExclusive ? LockType::WriteLock : LockType::ReadLock,
					range.first,
					isToEndOfFile ? 0 : range.last - range.first + 1,
					held->owner.processId,
					StringView{clientId.data(), static_cast<StringView::size_type>(clientId.size())}};
			return responseOk();
		}

		reply() << styxe::_9P2000L::Response::GetLock{LockType::Unlock,
													  req.start, req.length, req.proc_id, req.client_id};
		return responseOk();
	}

	/// The lock that a request is about.
	template <typename LockRequest>
	apsio::Result<LockTable::Lock>
	lockOf(LockRequest const& req, StringLiteral tag) {
		using styxe::_9P2000L::LockType;

		auto const maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry || !sessionHandler.findOpened(req.fid)) {
			return makeError(GenericError::BADF, tag);
		}
		if (req.type != LockType::ReadLock && req.type != LockType::WriteLock && req.type != LockType::Unlock) {
			return makeError(GenericError::INVAL, tag);
		}
		if (req.client_id.size() > Linux::MaxNameLength) {  // A host name: the server keeps a copy
			return makeError(GenericError::INVAL, tag);
		}

		auto maybeRange = LockTable::makeRange(req.start, req.length);
		if (!maybeRange) {
			return maybeRange.moveError();
		}

		return Ok(LockTable::Lock{
				(*maybeEntry).nodeId,
				*maybeRange,
				req.type == LockType::WriteLock,
				LockTable::Owner{sessionHandler.lockSession(), req.proc_id,
								 std::string{req.client_id.data(), req.client_id.size()}},
				req.fid});
	}

	// The VFS has no symbolic links, device nodes or extended attributes.
	/// Make a symbolic link, in a mounted tree only. The client resolves links: the server never follows them.
	MaybeTransition operator()(styxe::_9P2000L::Request::Symlink const& req) {
		auto maybeOk = requiresNode(req.fid, "symlink");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());
		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "symlink: invalid name");
		}

		return whenDone(sessionHandler.vfs().beginCreateSymlink(std::get<0>(*maybeOk).nodeId, req.name, req.symtgt,
																std::get<2>(*maybeOk)),
						[](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::INode::Id>&& maybeId) {
			return visiter.onNodeCreated<styxe::_9P2000L::Response::Symlink>(mv(maybeId));
		});
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::MkNode const&) {
		return responseNAK(Linux::NotSupported, "mknod: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::ReadLink const& req) {
		auto maybeOk = requiresNode(req.fid, "readlink");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		byte target[Linux::MaxPathLength];
		auto const maybeLength = sessionHandler.vfs().readSymlink(std::get<0>(*maybeOk).nodeId, wrapMemory(target));
		if (!maybeLength) {
			return responseNAK(maybeLength.getError());
		}
		if (*maybeLength > maxDataSize()) {
			return responseNAK(GenericError::RANGE, "readlink: message too small");
		}

		reply() << styxe::_9P2000L::Response::ReadLink{
				StringView{reinterpret_cast<char const*>(target), narrow_cast<StringView::size_type>(*maybeLength)}};
		return responseOk();
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::XAttrWalk const&) {
		return responseNAK(Linux::NotSupported, "xattrwalk: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::XAttrCreate const&) {
		return responseNAK(Linux::NotSupported, "xattrcreate: not supported");
	}


	/**
	 * Rename a link, replacing a file that has the new name, as rename(2) does. In memory, links can only be renamed
	 * within their directory: moving a file between directories is EXDEV, which clients handle by copying.
	 */
	kasofs::Vfs::Operation<void>
	beginRename(kasofs::User user, kasofs::INode::Id oldDirId, StringView oldName,
				kasofs::INode::Id newDirId, StringView newName) {
		if (!isValidName(newName)) {
			return kasofs::Vfs::Operation<void>{makeError(GenericError::INVAL, "rename: invalid name")};
		}

		return sessionHandler.vfs().beginRename(user, oldDirId, oldName, newDirId, newName,
												kasofs::Vfs::RenameMode::Replace);
	}


	/**
	 * What a fid names, with the current state of its node. An open fid keeps its file after the last link to it is
	 * removed; the node then has no links. A fid that is not open needs its node to be in the tree.
	 */
	apsio::Result<std::tuple<SessionProtocolHandler::FidEntry, kasofs::INode, kasofs::User>>
	requiresNode(styxe::Fid fid, StringLiteral tag) {
		auto maybeEntry = sessionHandler.entryByFid(fid);
		if (!maybeEntry) {
			return makeError(GenericError::BADF, tag);
		}

		auto& entry = *maybeEntry;
		if (auto const maybeOpened = sessionHandler.findOpened(fid)) {
			auto maybeStats = (*maybeOpened)->file.stat();
			if (!maybeStats) {
				return maybeStats.moveError();
			}

			return Ok(std::make_tuple(entry, *maybeStats, sessionHandler.user()));
		}

		auto maybeNode = sessionHandler.vfs().nodeById(entry.nodeId);
		if (!maybeNode) {
			return makeError(GenericError::NOENT, tag);
		}

		return Ok(std::make_tuple(entry, *maybeNode, sessionHandler.user()));
	}


	StyxeRequestVisiter(styxe::Tag tag, ByteWriter& outputStream, SessionProtocolHandler& handler, Server& server,
						Server::BaseConfig const& sessionConfig, ClientRecord& client, AsyncSessionBase& thisSession)
		: UnauthenticatedRequestVisiter{tag, outputStream, handler, server, sessionConfig, client}
		, sessionHandler{handler}
		, session{thisSession}
	{}


	SessionProtocolHandler&		sessionHandler;
	AsyncSessionBase&			session;
};


struct SessionStateHandler {

	MaybeTransition operator()(UnversionedSessionHandler& handler) {
		return styxe::parseVersionRequest(messageHeader, payloadStream, handler.maxMessageSize)
				.then([this, &handler](styxe::Request::Version req) {
					UnversionedRequestVisiter visiter{messageHeader.tag, outputStream, handler, authenticationPolicy};
					return visiter(req);
				});
	}

	MaybeTransition operator()(UnauthenticatedSessionHandler& handler) {
		return handler.parser()
				.parseRequest(messageHeader, payloadStream)
				.then([this, &handler](styxe::RequestMessage const& req) {
					return std::visit(UnauthenticatedRequestVisiter{messageHeader.tag, outputStream, handler, server,
																	config, client},
									  req);
				});
	}

	MaybeTransition operator()(SessionProtocolHandler& handler) {
		return handler.parser()
				.parseRequest(messageHeader, payloadStream)
				.then([this, &handler](styxe::RequestMessage&& req) {
					return std::visit(StyxeRequestVisiter{messageHeader.tag, outputStream, handler, server, config, client,
														  session},
									  req);
				});
	}

	SessionStateHandler(styxe::MessageHeader header, ByteReader& input, ByteWriter& output, Server& s,
						Auth::Policy const& policy, Server::BaseConfig const& sessionConfig, ClientRecord& clientRecord,
						AsyncSessionBase& thisSession) noexcept
		: messageHeader{header}
		, payloadStream{input}
		, outputStream{output}
		, server{s}
		, authenticationPolicy{policy}
		, config{sessionConfig}
		, client{clientRecord}
		, session{thisSession} {}

	styxe::MessageHeader messageHeader;
	ByteReader& payloadStream;
	ByteWriter& outputStream;

	Server& server;
	Auth::Policy const&		  authenticationPolicy;
	Server::BaseConfig const& config;
	ClientRecord& client;
	AsyncSessionBase& session;
};


struct MessageTypeNamer {

	StringView operator()(UnversionedSessionHandler const&) noexcept {
		return styxe::messageTypeToString(_type);
	}

	StringView operator()(UnauthenticatedSessionHandler const& handler) noexcept {
		return handler.parser().messageName(_type);
	}

	StringView operator()(SessionProtocolHandler const& handler) noexcept {
		return handler.parser().messageName(_type);
	}

	constexpr MessageTypeNamer(byte type) noexcept
		: _type{type}
	{}

	byte _type;
};


apsio::Result<styxe::MessageHeader>
AsyncSessionBase::parseMessageHeader(ByteReader& reader) const {
	return styxe::parseMessageHeader(reader);
}


styxe::size_type
AsyncSessionBase::maxMessageSize() const noexcept {
	if (auto const* handler = std::get_if<SessionProtocolHandler>(&_protocolHandler)) {
		return handler->parser().maxMessageSize();
	}
	if (auto const* handler = std::get_if<UnauthenticatedSessionHandler>(&_protocolHandler)) {
		return handler->parser().maxMessageSize();
	}

	return std::min(_config.maxMessageSize, Server::BaseConfig::InitialMessageSize);
}


apsio::Result<RequestSlot*>
AsyncSessionBase::findSlot() {
	auto const isFree = [](std::unique_ptr<RequestSlot> const& slot) noexcept {
		return slot->state == RequestSlot::State::Free;
	};
	auto const found = std::ranges::find_if(_slots, isFree);
	auto* slot = (found != _slots.end()) ? found->get() : nullptr;

	if (!slot) {
		if (_slots.size() >= _config.maxRequests) {
			return apsio::Result<RequestSlot*>{types::okTag, nullptr};
		}

		auto ownMemory = server().buffers().reserve(sizeof(RequestSlot));
		if (!ownMemory) {
			return withoutSlot(ownMemory.moveError());
		}
		try {
			slot = _slots.emplace_back(std::make_unique<RequestSlot>(MemoryResource{}, MemoryResource{})).get();
			slot->ownMemory = ownMemory.moveResult();
		} catch (std::bad_alloc const&) {
			return makeError(GenericError::NOMEM, "request");
		}
	}

	auto fits = fitBuffers(*slot);
	return fits ? apsio::Result<RequestSlot*>{types::okTag, slot} : withoutSlot(fits.moveError());
}


apsio::Result<RequestSlot*>
AsyncSessionBase::withoutSlot(apsio::Error&& reason) const {

	// Without memory for one more request, there is still the memory of those that are worked on
	auto const isInUse = [](std::unique_ptr<RequestSlot> const& other) noexcept {
		return other->state != RequestSlot::State::Free;
	};
	return std::ranges::any_of(_slots, isInUse) ? apsio::Result<RequestSlot*>{types::okTag, nullptr}
												: apsio::Result<RequestSlot*>{mv(reason)};
}


bool
AsyncSessionBase::isPending(styxe::Tag tag) const noexcept {
	return std::ranges::any_of(_slots,
							   [tag](std::unique_ptr<RequestSlot> const& slot) noexcept {
								   return slot->isPending() && !slot->isAbandoned && slot->tag == tag;
							   }) ||
		   (_newsWait && (*_newsWait).tag == tag);
}


apsio::Result<void>
AsyncSessionBase::fitBuffers(RequestSlot& slot) {
	auto const size = std::min(maxMessageSize(), SmallMessageSize);
	for (auto* buffer : {&slot.requestBuffer, &slot.responseBuffer}) {
		if (buffer->view().size() >= size) {
			continue;
		}

		auto maybeBuffer = server().buffers().allocate(size);
		if (!maybeBuffer) {
			return maybeBuffer.moveError();
		}
		*buffer = maybeBuffer.moveResult();
	}

	return Ok();
}


MutableMemoryView
AsyncSessionBase::responseSpace(RequestSlot& slot) const noexcept {
	auto space = slot.responseView();
	return space.slice(0, std::min<size_t>(space.size(), maxMessageSize()));
}


size_t
AsyncSessionBase::largestRequest() const noexcept {
	auto const size = size_t{maxMessageSize()};
	if (isAttached()) {
		return size;
	}

	auto const maxProof = size_t{_config.maxExchangeSize} + MaxFixedPart;
	return std::min(size, std::max<size_t>(SmallMessageSize, maxProof));
}


size_t
AsyncSessionBase::responseSizeOf(styxe::MessageHeader header, MemoryView payload) const noexcept {
	auto const isReading = header.type == styxe::messageCodeOf<styxe::Request::Read>()
			|| header.type == styxe::messageCodeOf<styxe::_9P2000L::Request::ReadDir>();
	if (header.type == styxe::messageCodeOf<styxe::_9P2000E::Request::ShortRead>()) {
		return std::min<size_t>(MaxShortReadSize + MaxFixedPart, maxMessageSize());
	}
	if (!isReading || !isAttached()) {  // Whatever else is asked for is small
		return 0;
	}

	auto fid = uint32{0};
	auto offset = uint64{0};
	auto count = uint32{0};
	auto reader = ByteReader{payload};
	auto const isRead = reader.readLE(fid) && reader.readLE(offset) && reader.readLE(count);

	return isRead ? std::min<size_t>(size_t{count} + MaxFixedPart, maxMessageSize()) : 0;
}


void
AsyncSessionBase::switchState(SessionHandler&& newHandler) {
	if (auto* attached = std::get_if<SessionProtocolHandler>(&_protocolHandler)) {
		attached->clunkAll();
	}

	_protocolHandler = mv(newHandler);
	if (auto* const feed = changeFeed()) {
		feed->setListener(*this);
	}
	if (isAttached() && _newsWait) {  // The client has attached again: its request gets an answer
		(*_newsWait).isOver = true;
	} else {
		_newsWait.reset();
	}
}


apsio::Result<void>
AsyncSessionBase::prepareNews() {
	auto const size = std::min(maxMessageSize(), MaxNewsSize);
	if (_newsSlot.state == RequestSlot::State::Sending || _newsSlot.responseBuffer.view().size() >= size) {
		return Ok();
	}

	auto maybeBuffer = server().buffers().allocate(size);
	if (!maybeBuffer) {
		return maybeBuffer.moveError();
	}

	_newsSlot.responseBuffer = maybeBuffer.moveResult();
	return Ok();
}


bool
AsyncSessionBase::awaitNews(styxe::Tag tag, uint32 count) noexcept {
	if (_newsWait) {
		return false;
	}

	_newsWait = NewsWait{tag, count};
	return true;
}


apsio::Result<bool>
AsyncSessionBase::writeNews() {
	auto* const feed = changeFeed();
	auto const isReady = _newsWait && ((*_newsWait).isOver || (feed && feed->hasNews()));
	if (!isReady || _newsSlot.state == RequestSlot::State::Sending) {
		return Ok(false);
	}

	auto const wait = *_newsWait;
	auto buffer = _newsSlot.responseBuffer.view();
	auto writer = ByteWriter{buffer.slice(0, std::min<size_t>(buffer.size(), maxMessageSize()))};
	auto response = styxe::ResponseWriter{writer, wait.tag};
	auto dataWriter = response << styxe::Response::Partial::Read{};
	auto dest = dataWriter.viewRemainder();
	dataWriter.update(wait.isOver ? 0 : feed->write(dest.slice(0, std::min<size_t>(dest.size(), wait.count))));
	auto maybeResponse = response.finish();
	if (!maybeResponse) {
		return Error{maybeResponse.getError()};
	}

	logHeader(response.header(), "←");
	_newsWait.reset();
	_newsSlot.tag = wait.tag;
	_newsSlot.response = *maybeResponse;
	return Ok(true);
}


void
AsyncSessionBase::finishEnded(RequestSlot& slot) {
	auto const changes = _changes.lock();
	if (slot.work->names && changes && changes->hasSessions()) {  // Otherwise the VFS may be gone, and nobody has to know
		slot.work->names->finishEnded();
	}
}


void
AsyncSessionBase::tellOfWrite(kasofs::INode::Id id, bool hasEnded) {
	if (!hasEnded) {
		auto const own = ChangeFeed::OwnChanges{changeFeed()};
		server().vfs().changed(id, kasofs::ChangeKind::Content);
	} else if (auto const changes = _changes.lock()) {
		changes->writtenByEnded(id);
	}
}


apsio::Result<RequestOutcome>
AsyncSessionBase::handleRequest(RequestSlot& slot, styxe::MessageHeader header, MemoryView payload) {
	auto payloadReader = ByteReader{payload};
	// The size negotiated bounds every response, whatever writes it
	auto responseWriter = ByteWriter{responseSpace(slot)};

	try {
		auto maybeTransition = [&]() {
			auto const own = ChangeFeed::OwnChanges{changeFeed()};
			return std::visit(SessionStateHandler{header, payloadReader, responseWriter, server(), *_authPolicy,
												  _config, _client, *this},
							  _protocolHandler);
		}();
		if (!maybeTransition) {
			return maybeTransition.moveError();
		}

		auto& transition = *maybeTransition;
		if (transition.work) {
			return Ok(RequestOutcome{{}, std::nullopt, mv(transition.work)});
		}
		if (transition.isHeld) {
			auto held = RequestOutcome{};
			held.isHeld = true;
			return Ok(mv(held));
		}

		logHeader(transition.responseHeader, "←");
		if (transition.newHandler) {
			switchState(mv(*transition.newHandler));
		}

		return Ok(RequestOutcome{transition.response, transition.sendAfter, std::nullopt});
	} catch (std::bad_alloc const&) {
		// An operation may have been left half done: end this session, but not the server.
		return makeError(GenericError::NOMEM, "request");
	} catch (std::length_error const&) {  // A size that no container can have
		return makeError(GenericError::NOMEM, "request");
	}
}


apsio::Result<MemoryView>
AsyncSessionBase::finishRequest(RequestSlot& slot, FileWork::Reply reply, FileWork::Outcome&& outcome) {
	auto* const handler = std::get_if<SessionProtocolHandler>(&_protocolHandler);
	if (!handler) {
		return makeError(GenericError::PERM, "response");
	}

	auto& piped = slot.work->piped;
	if (piped && (!outcome || piped->size == 0)) {  // An error, or all of the data is in the buffer
		piped.reset();
	}
	if (piped) {
		auto const inBuffer	   = *outcome - piped->size;
		auto const maybePrefix = styxe::encodeReadResponsePrefix(slot.tag, *outcome, maxMessageSize());
		if (!maybePrefix) {
			return Error{maybePrefix.getError()};
		}

		auto const prefix = (*maybePrefix).data();
		auto response = responseSpace(slot).slice(0, prefix.size() + inBuffer);
		auto written = response.write(prefix);
		if (!written) {
			return written.moveError();
		}

		logHeader(styxe::makeHeaderWithPayload(styxe::messageCodeOf<styxe::Response::Read>(), slot.tag,
											   narrow_cast<styxe::size_type>(prefix.size() - styxe::headerSize() + *outcome)),
				  "←");
		return Ok(MemoryView{response});
	}

	auto writer = ByteWriter{responseSpace(slot)};
	auto visiter = StyxeRequestVisiter{slot.tag, writer, *handler, server(), _config, _client, *this};
	auto const own = ChangeFeed::OwnChanges{changeFeed()};
	return (slot.work->names ? static_cast<AnsweredWork&>(*slot.work->names).finish(visiter)
							 : visiter.finish(reply, mv(outcome)))
			.then([this](SessionStateTransition const& transition) {
				logHeader(transition.responseHeader, "←");
				return transition.response;
			});
}


void
AsyncSessionBase::endWithoutMemory() {
	runsOutOfMemory([this]() { logError(makeError(GenericError::NOMEM, "session")); });
	terminate();
}


void
AsyncSessionBase::logError(asio::error_code const& ec) const {
	std::cerr << "Session error: " << ec << ". Session will be closed.\n";
}


void
AsyncSessionBase::logError(Error const& ec) const {
	std::cerr << "Session error: " << ec << ". Session will be closed.\n";
}


void
AsyncSessionBase::logHeader(styxe::MessageHeader const& header, char const* dirGlyph) const {
	if (!_config.logsMessages) {
		return;
	}

	std::clog << dirGlyph
			<< " [" << std::setw(5) << header.messageSize << "] "
			<< std::visit(MessageTypeNamer{header.type}, _protocolHandler) << ' '
			<< header.tag
			<< '\n';
}
