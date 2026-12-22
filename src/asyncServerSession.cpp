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

#include <styxe/styxe.hpp>

#include <solace/output_utils.hpp>
#include <solace/posixErrorDomain.hpp>

#include <cstdio>    // snprintf
#include <cstring>   // strlen
#include <iostream>  // std::clog
#include <iomanip>   // std::setw

#include <grp.h>  // getgrgid_r
#include <pwd.h>  // getpwuid_r


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;



void apsio::logConnection(asio::local::stream_protocol::socket const& channel) {
	std::clog << "Local connection from: '"
			  << channel.remote_endpoint() << '\''
			  << std::endl;
}

void apsio::logConnection(asio::ip::tcp::socket const& channel) {
	std::clog << "Remote connection from: '"
			  << channel.remote_endpoint().address() << ':' << channel.remote_endpoint().port() << '\''
			  << std::endl;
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
	if (kasofs::isDirectory(inode)) {
		return styxe::QidType::DIR;
	}

	return styxe::QidType::FILE;
}

/**
 * Qid of a node. Its path must be unique among the files of the server: it is made of the node's id, which the
 * VFS never reuses, rather than of data of the node's driver, which several drivers can repeat.
 */
styxe::Qid
nodeToQid(kasofs::INode::Id id, kasofs::INode const& inode) noexcept {
	return styxe::Qid {
		(static_cast<uint64>(id.gen) << 32) | id.index,
		inode.version,
		static_cast<byte>(mapType(inode))
	};
}


uint32
kasofsPermissionsTo9pMode(kasofs::INode const& inode) noexcept {
	uint32 mode = inode.permissions.value & 0777;

	if (kasofs::isDirectory(inode)) {
		mode |= static_cast<uint32>(styxe::DirMode::DIR);
		if (inode.permissions.user().can(kasofs::Permissions::READ)) { mode |= 0100; }
		if (inode.permissions.group().can(kasofs::Permissions::READ)) { mode |= 0010; }
		if (inode.permissions.others().can(kasofs::Permissions::READ)) { mode |= 0001; }
	}

	// TODO(abbyssoul): Set .u extended attributes
	return mode;
}

styxe::Qid
authQid(AuthFile const& SOLACE_UNUSED(strategy)) noexcept {
	return styxe::Qid{0, 0, static_cast<byte>(styxe::QidType::AUTH)};
}


/**
 * Storage for the owner and group names of a stat record. Users are the host's accounts, as Auth::Strategy
 * authenticates them, so names come from the host's user and group databases.
 */
struct OwnerNames {
	char userRecord[1024];  //!< Big enough for a passwd record on common systems
	char groupRecord[1024];  //!< Big enough for a group record with a modest member list
};


/// Write a numeric id as decimal into the buffer: the name of an id that has no account.
StringView
idAsName(uint32 id, char* buffer, size_t size) noexcept {
	auto const length = snprintf(buffer, size, "%u", id);

	return StringView{buffer, static_cast<StringView::size_type>(length > 0 ? length : 0)};
}

/// Name of the host account with the given uid, or the uid as a decimal number.
StringView
userName(uint32 uid, char (&buffer)[sizeof(OwnerNames::userRecord)]) noexcept {
	passwd record;
	passwd* found = nullptr;
	if (getpwuid_r(uid, &record, buffer, sizeof(buffer), &found) == 0 && found == &record) {
		return StringView{record.pw_name};
	}

	return idAsName(uid, buffer, sizeof(buffer));
}

/// Name of the host group with the given gid, or the gid as a decimal number.
StringView
groupName(uint32 gid, char (&buffer)[sizeof(OwnerNames::groupRecord)]) noexcept {
	group record;
	group* found = nullptr;
	if (getgrgid_r(gid, &record, buffer, sizeof(buffer), &found) == 0 && found == &record) {
		return StringView{record.gr_name};
	}

	return idAsName(gid, buffer, sizeof(buffer));
}


/// Stat record of a node. Its owner and group names are views into 'names', which must outlive the record.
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

	stats.uid = userName(inode.owner.uid, names.userRecord);
	stats.gid = groupName(inode.owner.gid, names.groupRecord);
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
	static constexpr byte DirectoryType = 4;  //!< DT_DIR
	static constexpr byte RegularType = 8;  //!< DT_REG
	static constexpr uint32 NotSupported = 95;  //!< EOPNOTSUPP
	static constexpr uint32 V9fsMagic = 0x01021997;  //!< Filesystem type of 9P mounts
	static constexpr uint32 MaxNameLength = 255;
	static constexpr uint32 BlockSize = 4096;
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


/// A version the server speaks: one of the 9P2000 dialects.
struct NegotiatedVersion {
	StringView	version;
	Dialect		dialect{Dialect::Base};
};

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
	if (requestedVersion.startsWith(styxe::kProtocolVersion)) {
		return NegotiatedVersion{styxe::kProtocolVersion, Dialect::Base};
	}

	return none;
}


/// Errno code of an error, for the dialects that report one. Errors that carry no errno are I/O errors.
uint32
errnoOf(Error const& error) noexcept {
	auto const value = error.value();
	return (error.domain() == SystemCategory && value > 0)
			? static_cast<uint32>(value)
			: static_cast<uint32>(GenericError::IO);
}



struct SessionStateTransition {
	styxe::MessageHeader	responseHeader;
	SessionHandler			newHandler;
};


using MaybeTransition = apsio::Result<SessionStateTransition>;

apsio::Result<SessionStateTransition>
unsupportedMessage() /*noexcept */{
	return makeError(GenericError::PERM, "unsupported");
}


apsio::Result<AuthFile>
make_auth(StringView uname, Optional<uint32> uid, StringView resource, Auth::Strategy& strategy) {

	auto maybeName = makeString(uname);
	if (!maybeName)
		return maybeName.moveError();

	auto maybeResource = makeString(resource);
	if (!maybeResource)
		return maybeResource.moveError();

	return apsio::Result<AuthFile>{types::okTag, in_place,
				maybeName.moveResult(),
				mv(uid),
				maybeResource.moveResult(),
				strategy
			};
}

}  // anonymous namespace



Auth::Strategy&
UnauthenticatedSessionHandler::findAuthStrategy(StringView uname,
												   Optional<uint32> uid,
												   StringView resource) {
	return authPolicy()->findAuthStrategyFor({uname, resource});
}


apsio::Result<kasofs::User>
UnauthenticatedSessionHandler::authenticate(styxe::Fid afid, StringView name, Optional<uint32> uid, StringView res) {
	auto it = _fidToAuth.find(afid);
	if (it == _fidToAuth.end()) {
		return makeError(GenericError::IO, "authenticate");
	}

	auto& authFile = it->second;
	return authFile.authenticate(name, uid, res);
}


styxe::Qid
UnauthenticatedSessionHandler::beginAuth(styxe::Fid fid, AuthFile&& file) {
	auto it = _fidToAuth.try_emplace(fid, mv(file));
	auto& emplacedFile = it.first->second;

	return authQid(emplacedFile);
}


apsio::Result<AuthFile&>
UnauthenticatedSessionHandler::findAuthForFid(styxe::Fid fid) {
	auto it = _fidToAuth.find(fid);
	if (it == _fidToAuth.end())
		return makeError(GenericError::IO, "find");

	return Result<AuthFile&>{types::okTag, std::ref(it->second)};
}



Optional<StringView>
SessionProtocolHandler::linkName(FidEntry entry) const noexcept {
	if (entry.isRoot()) {
		return StringView{"/"};
	}

	auto const maybeLink = _vfs.get().entryOf(entry.parentId, entry.nodeId);
	if (!maybeLink) {
		return none;
	}

	return (*maybeLink).name;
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

	MaybeTransition operator()(styxe::Request::Version const& req) {
		const auto minMessageSize = std::min(unversionedHandler.maxPayloadSize, req.msize);
		auto const negotiated = selectProtocol(req.version);

		// The version proposed is not supported - reply with 'UnknownProtocolVersion'
		if (!negotiated) {
			responseWriter << styxe::Response::Version{minMessageSize, styxe::kUnknownProtocolVersion};
			return responseOk();
		}

		auto const [version, sessionDialect] = *negotiated;
		auto versionedParser = styxe::createRequestParser(version, minMessageSize);
		if (!versionedParser) {  // If failed to create a parser for the version, reply with 'UnknownProtocolVersion'
			responseWriter << styxe::Response::Version{minMessageSize, styxe::kUnknownProtocolVersion};
			return responseOk();
		}

		// Propose selected version and switch parser for a versioned one.
		responseWriter << styxe::Response::Version{minMessageSize, version};
		return transitTo<UnauthenticatedSessionHandler>(versionedParser.moveResult(), authPolicy,
														mv(unversionedHandler), sessionDialect);
	}

	MaybeTransition
	responseOk() noexcept {
		return SessionStateTransition{responseWriter.header(), mv(unversionedHandler)};
	}

	MaybeTransition
	transit(SessionHandler&& newSessionHandler) {
		return SessionStateTransition{responseWriter.header(), mv(newSessionHandler)};
	}

	template<typename NextState, typename...Args>
	MaybeTransition
	transitTo(Args&&...args) {
		return SessionStateTransition{responseWriter.header(), NextState{fwd<Args>(args)...}};
	}


	/// Reply with an error in the form of the session's dialect: a message, an errno code, or both.
	MaybeTransition
	error(SessionHandler&& newSessionHandler, uint32 errorCode, StringView message) {
		switch (dialect) {
		case Dialect::Linux:
			responseWriter << styxe::_9P2000L::Response::LError{errorCode};
			break;
		case Dialect::Unix:
			responseWriter << styxe::_9P2000U::Response::Error{{message}, errorCode};
			break;
		case Dialect::Base:
		case Dialect::Erlang:
			responseWriter << styxe::Response::Error{message};
			break;
		}

		return SessionStateTransition{responseWriter.header(), mv(newSessionHandler)};
	}

	MaybeTransition
	error(SessionHandler&& newSessionHandler, StringView message) {
		return error(mv(newSessionHandler), static_cast<uint32>(GenericError::IO), message);
	}

	MaybeTransition
	error(SessionHandler&& newSessionHandler, GenericError errCode, StringView message) {
		return error(mv(newSessionHandler), static_cast<uint32>(errCode), message);
	}

	MaybeTransition
	error(SessionHandler&& newSessionHandler, Error const& err) {
		auto const domain = findErrorDomain(err.domain());
		if (domain) {
			auto const message = (*domain).message(err.value());
			return error(mv(newSessionHandler), errnoOf(err), message.view());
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
		return error(mv(newSessionHandler), errnoOf(err),
					 StringView{static_cast<char const*>(written.dataAddress()),
								static_cast<StringView::size_type>(written.size())});
	}


	UnversionedRequestVisiter(styxe::Tag responseTag,
							  ByteWriter& outputStream,
							  UnversionedSessionHandler& handler,
							  std::shared_ptr<Auth::Policy> auth)
		: unversionedHandler{handler}
		, authPolicy{mv(auth)}
		, responseWriter{outputStream, responseTag}
	{}

	UnversionedSessionHandler&		unversionedHandler;
	std::shared_ptr<Auth::Policy>	authPolicy;
	Dialect							dialect{Dialect::Base};  //!< Until a version is negotiated, the base protocol

	styxe::ResponseWriter			responseWriter;
};


struct UnauthenticatedRequestVisiter: public UnversionedRequestVisiter {

	using UnversionedRequestVisiter::operator();

	auto responseOk() { return transit(mv(_unauthenticatedHandler)); }
	auto responseNAK(StringView message) { return error(mv(_unauthenticatedHandler), message); }
	auto responseNAK(Error const& err) { return error(mv(_unauthenticatedHandler), err); }
	auto responseNAK(GenericError errCode, StringView message) {
		return error(mv(_unauthenticatedHandler), errCode, message);
	}

	MaybeTransition operator()(styxe::Request::Auth const& req) {
		return handleAuthRequest(req.afid, req.uname, none, req.aname);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Auth const& req) {
		return handleAuthRequest(req.afid, req.uname, req.n_uname, req.aname);
	}

	MaybeTransition operator()(styxe::Request::Attach const& req) {
		return handleAttachRequest(req.fid, req.afid, req.uname, none, req.aname);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Attach const& req) {
		return handleAttachRequest(req.fid, req.afid, req.uname, req.n_uname, req.aname);
	}


	// Note: It should be possible to read data from afid if selected authentication scheme supports it
	MaybeTransition operator()(styxe::Request::Read const& req) {
		auto maybeStrategy = _unauthenticatedHandler.findAuthForFid(req.fid);
		if (!maybeStrategy) {
			return responseNAK("Not attached fid");
		}
		// TODO(abbyssoul): not yet implemented
		// AuthStrategy& strategy = (*maybeStrategy);
		// responseWriter << styxe::Response::Read{*maybeBytesWritten};

		return unsupportedMessage();
	}


	// Note: Write call is used to write authentication details into provided afid
	MaybeTransition operator()(styxe::Request::Write const& req) {
		auto maybeStrategy = _unauthenticatedHandler.findAuthForFid(req.fid);
		if (!maybeStrategy) {
			return responseNAK("Not attached fid");
		}

		AuthFile& strategy = (*maybeStrategy);
		auto maybeBytesWritten = strategy.write(req.data, req.offset);
		if (!maybeBytesWritten) {
			return responseNAK(maybeBytesWritten.getError());
		}

		responseWriter << styxe::Response::Write{narrow_cast<styxe::size_type>(*maybeBytesWritten)};
		return responseOk();
	}


	/**
	 * 9P2000.e session resumption. Sessions are not kept after their connection closes, so no key is known:
	 * the client authenticates and attaches anew, as the extension provides for.
	 */
	MaybeTransition operator()(styxe::_9P2000E::Request::Session const&) {
		return error(mv(_unauthenticatedHandler), GenericError::NOENT, "session: unknown session key");
	}


	UnauthenticatedRequestVisiter(styxe::Tag responseTag,
								  ByteWriter& outputStream,
								  UnauthenticatedSessionHandler& handler,
								  kasofs::Vfs& vfs)
		: UnversionedRequestVisiter{responseTag, outputStream, handler, handler.authPolicy()}
		, _unauthenticatedHandler{handler}
		, _vfs{vfs}
	{
		dialect = handler.dialect();
	}

protected:

	apsio::Result<SessionStateTransition>
	handleAuthRequest(styxe::Fid afid, StringView uname, Optional<uint32> uid, StringView aname) {
		// Prepare authentication mechanism for a new user idenfied as req.uname who wants to access resource req.aname

		// SEC: TODO: DO NOT open unlimited number of auth files for each auth request - as it can lead to DoS

		// TODO(abbyssoul): Even if user name is not valid - but auth is enabled - we should reply with ok, not an error
		auto& authStrategy = _unauthenticatedHandler.findAuthStrategy(uname, uid, aname);

		// 9PSEC: http://knusbaum.com/useful/rfc9p2000#P9SEC
		// If no auth is required - client must set its afid to NOFID on attach.
		if (!authStrategy.isRequired) {
			return responseNAK("Auth not required");
		}

		auto maybeAuthFile = make_auth(uname, uid, aname, authStrategy);
		if (!maybeAuthFile) {
			// ???? Internal server error! Close the session
			responseWriter << styxe::Response::Auth{};
			return responseOk();
		}

		auto authQid = _unauthenticatedHandler.beginAuth(afid, maybeAuthFile.moveResult());
		responseWriter << styxe::Response::Auth{authQid};  // authQid(authFile)};
		return responseOk();


		/*
		auto& authFile = *maybeAuthFile;
		if (!authFile.isAuthRequired()) {
			return responseNAK("Auth not required");
		}

		responseWriter << styxe::Response::Auth{authQid(authFile)};
		return responseOk();
		*/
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
		auto& authStrategy = _unauthenticatedHandler.findAuthStrategy(uname, uid, aname);

		auto user = (afid == styxe::kNoFID && !authStrategy.isRequired)
				? authStrategy.authenticate(uname, uid, aname, {})
				: _unauthenticatedHandler.authenticate(afid, uname, uid, aname);

		if (!user) {  // Authentication failed / incomplete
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

		responseWriter << styxe::Response::Attach{nodeToQid(treeId, *maybeTreeNode)};

		return transitTo<SessionProtocolHandler>(*user, _vfs, fid, treeId, mv(_unauthenticatedHandler));
	}

private:

	UnauthenticatedSessionHandler&  _unauthenticatedHandler;
	kasofs::Vfs&					_vfs;
};


/**
 * Handler for Styxe Request messages
 * It is to be used as a visiter of styxe::Request variant
 */
struct StyxeRequestVisiter final : public UnauthenticatedRequestVisiter {

	using UnauthenticatedRequestVisiter::operator();

	auto responseOk() { return transit(mv(sessionHandler)); }
	auto responseNAK(StringView message) { return error(mv(sessionHandler), message); }
	auto responseNAK(Error const& err) { return error(mv(sessionHandler), err); }
	auto responseNAK(GenericError errCode, StringView message) { return error(mv(sessionHandler), errCode, message); }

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

		if (sessionHandler.findOpened(req.fid)) {
			return responseNAK(GenericError::BADF, "walk: fid is open");
		}

		// The new fid may be the fid itself: then the fid is moved along the path.
		if (req.newfid != req.fid && sessionHandler.entryByFid(req.newfid)) {
			return responseNAK("Fid already in use");
		}

		if (req.path.size() > styxe::kMaxWalkElements) {
			return responseNAK(GenericError::INVAL, "walk: too many path elements");
		}

		if (req.path.empty()) {  // Requesting fid dup:
			if (req.newfid != req.fid) {
				sessionHandler.hashFid(req.newfid, *maybeEntry);
			}

			responseWriter << styxe::Response::Walk{0, {}};
			return responseOk();
		}

		styxe::Response::Walk resp{0, {}};
		auto walked = walkFrom(*maybeEntry, req.path, resp);
		if (!walked) {
			if (resp.nqids == 0) {  // Not even the first element could be walked
				return responseNAK(walked.getError());
			}

			responseWriter << resp;  // Partial walk: the client learns how far the path exists
			return responseOk();
		}

		sessionHandler.removeEntryByFid(req.newfid);  // When the fid itself is moved
		sessionHandler.hashFid(req.newfid, *walked);

		responseWriter << resp;
		return responseOk();
	}


	/**
	 * Open the file 'fid' names. With OTRUNC, the file is truncated first, which needs write permission.
	 * With ORCLOSE, the file is removed when the fid is clunked, which needs write permission to its directory.
	 */
	apsio::Result<styxe::Qid>
	openFid(styxe::Request::Open const& req) {
		auto maybeOk = requiresNode(req.fid, "open");
		if (!maybeOk)
			return Error{maybeOk.getError()};

		auto [entry, node, user] = *maybeOk;
		if (sessionHandler.findOpened(req.fid)) {
			return makeError(GenericError::BADF, "open: fid is open");
		}

		auto const truncates = (req.mode.mode & styxe::OpenMode::TRUNC) != 0;
		auto const removesOnClunk = (req.mode.mode & styxe::OpenMode::RCLOSE) != 0;
		if (kasofs::isDirectory(node) && (truncates || removesOnClunk)) {
			return makeError(GenericError::ISDIR, "open: a directory can not be truncated or removed on close");
		}

		auto& vfs = sessionHandler.vfs();
		if (removesOnClunk) {
			auto const maybeParent = vfs.nodeById(entry.parentId);
			if (entry.isRoot() || !maybeParent || !(*maybeParent).userCan(user, kasofs::Permissions::WRITE)) {
				return makeError(GenericError::PERM, "open: ORCLOSE");
			}
		}

		if (truncates) {
			auto truncated = vfs.open(user, entry.nodeId, kasofs::Permissions::WRITE)
					.then([](kasofs::File&& file) { return file.truncate(0); });
			if (!truncated) {
				return Error{truncated.getError()};
			}
		}

		auto maybeFile = vfs.open(user, entry.nodeId, modeToOp(req.mode));
		if (!maybeFile) {
			return Error{maybeFile.getError()};
		}

		auto const maybeStats = maybeFile.unwrap().stat();
		if (!maybeStats) {
			return Error{maybeStats.getError()};
		}

		sessionHandler.addOpened(req.fid, maybeFile.moveResult());
		if (removesOnClunk) {
			sessionHandler.removeOnClunk(req.fid);
		}

		return Ok(nodeToQid(entry.nodeId, *maybeStats));
	}

	MaybeTransition operator()(styxe::Request::Open const& req) {
		auto const maybeQid = openFid(req);
		if (!maybeQid) {
			return responseNAK(maybeQid.getError());
		}

		responseWriter << styxe::Response::Open{*maybeQid, 0};
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Stat const& req) {
		auto maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry) {
			return responseNAK("Not attached fid");
		}

		auto& vfs = sessionHandler.vfs();
		auto& entry = *maybeEntry;
		auto maybeFsNode = vfs.nodeById(entry.nodeId);
		if (!maybeFsNode)
			return responseNAK(GenericError::NOENT, "stat");

		auto const maybeName = sessionHandler.linkName(entry);
		if (!maybeName)  // Another session removed the link
			return responseNAK(GenericError::NOENT, "stat");

		OwnerNames names;
		auto nodeMeta = nodeStats(vfs, kasofs::Entry{*maybeName, entry.nodeId}, *maybeFsNode, names);
		if (sessionHandler.dialect() == Dialect::Unix) {
			auto const extended = unixStats(nodeMeta, *maybeFsNode);
			responseWriter << styxe::_9P2000U::Response::Stat{
								  narrow_cast<styxe::var_datum_size_type>(styxe::protocolSize(extended)),
								  extended};
			return responseOk();
		}

		auto const datumSize = styxe::protocolSize(nodeMeta);
		responseWriter << styxe::Response::Stat{
								  narrow_cast<styxe::var_datum_size_type>(datumSize),
								  nodeMeta};
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Flush const&) {
		// NOTE: In a single threaded environment - there are no concurrent operations
		responseWriter << styxe::Response::Flush{};
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Clunk const& req) {
		auto maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry) {
			return responseNAK("Not attached");
		}

		auto const removes = sessionHandler.isRemovedOnClunk(req.fid);
		sessionHandler.removeOpened(req.fid);
		sessionHandler.removeEntryByFid(req.fid);

		// Opened with ORCLOSE: clunk succeeds even if the file can no longer be removed.
		if (removes) {
			if (auto const maybeName = sessionHandler.linkName(*maybeEntry)) {
				sessionHandler.vfs().unlink(sessionHandler.user(), (*maybeEntry).parentId, *maybeName);
			}
		}

		responseWriter << styxe::Response::Clunk{};
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Read const& req) {
		auto maybeOk = requiresNode(req.fid, "read");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, node, user] = *maybeOk;

		if (kasofs::isDirectory(node)) {
			auto& vfs = sessionHandler.vfs();
			auto dirWriter = styxe::DirListingWriter{responseWriter, req.count, req.offset};
			OwnerNames names;  // Each record is encoded before the next one reuses the names
			auto maybeIter = vfs.enumerateDirectory(user, fidEntry.nodeId);
			if (!maybeIter)
				return responseNAK(maybeIter.getError());

			for (auto entry : *maybeIter) {
				auto entryNode = vfs.nodeById(entry.nodeId);
				if (!entryNode) {
					return responseNAK(GenericError::IO, "read");
				}

				auto const stats = nodeStats(vfs, entry, *entryNode, names);
				auto const encoded = (sessionHandler.dialect() == Dialect::Unix)
						? dirWriter.encode(unixStats(stats, *entryNode))
						: dirWriter.encode(stats);
				if (!encoded) {
					break;
				}
			}

			return responseOk();
		}

		// Case of 'regular' a file:
		auto maybeOpenedFile = sessionHandler.findOpened(req.fid);
		if (!maybeOpenedFile)
			return responseNAK("not opened");

		auto& file = *(*maybeOpenedFile);
		auto maybeOffset = file.seekRead(req.offset, kasofs::Filesystem::SeekDirection::FromStart);
		if (!maybeOffset)
			return responseNAK(maybeOffset.getError());

		auto dataWriter = responseWriter << styxe::Response::Partial::Read{};
		MutableMemoryView dataDest = dataWriter.viewRemainder();
		auto maybeReader = file.read(dataDest.slice(0, req.count));
		if (!maybeReader)
			return responseNAK(maybeReader.getError());
		dataWriter.update(*maybeReader);

		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Write const& req) {
		auto maybeOk = requiresNode(req.fid, "write");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, node, user] = *maybeOk;

		if (kasofs::isDirectory(node)) {  // Writing directories prohibited
			return responseNAK(GenericError::ISDIR, "write");
		}

		// Case of a file:
		auto maybeOpenedFile = sessionHandler.findOpened(req.fid);
		if (!maybeOpenedFile)
			return responseNAK("not opened");

		auto& file = *(*maybeOpenedFile);
		auto maybeOffset = file.seekWrite(req.offset, kasofs::Filesystem::SeekDirection::FromStart);
		if (!maybeOffset)
			return responseNAK(maybeOffset.getError());

		auto bytesWritten = file.write(req.data);
		if (!bytesWritten) {
			return responseNAK(bytesWritten.getError());
		}

		responseWriter << styxe::Response::Write{narrow_cast<styxe::size_type>(*bytesWritten)};
		return responseOk();
	}


	/**
	 * Create a file or directory in the directory 'fid' names, open it, and make 'fid' name the new file.
	 * Directories are always created. Regular files are created only if the server is configured with a kind of
	 * node for them, as a VFS can hold files served by several drivers.
	 */
	apsio::Result<styxe::Qid>
	createInFid(styxe::Request::Create const& req) {
		auto maybeOk = requiresNode(req.fid, "create");
		if (!maybeOk)
			return Error{maybeOk.getError()};

		auto [fidEntry, dirNode, user] = *maybeOk;
		if (!kasofs::isDirectory(dirNode)) {
			return makeError(GenericError::NOTDIR, "create");
		}

		if (sessionHandler.findOpened(req.fid)) {
			return makeError(GenericError::BADF, "create: fid is open");
		}

		if (!isValidName(req.name)) {
			return makeError(GenericError::INVAL, "create: invalid name");
		}

		auto const isDir = (req.perm & static_cast<uint32>(styxe::DirMode::DIR)) != 0;
		auto const openMode = req.mode.mode;
		if (isDir && ((openMode & 0x03) != styxe::OpenMode::READ || (openMode & styxe::OpenMode::TRUNC) != 0)) {
			return makeError(GenericError::ISDIR, "create: a directory can only be opened for reading");
		}

		if (!isDir && !newFileKind) {
			return makeError(GenericError::PERM, "create: server does not create files");
		}

		// The new node's permissions are limited by the directory's, as 9P requires: done by Vfs::mknode.
		auto& vfs = sessionHandler.vfs();
		auto const dirId = fidEntry.nodeId;
		auto const perms = kasofs::FilePermissions{req.perm & 0777};
		auto const maybeNodeId = isDir
				? vfs.createDirectory(dirId, req.name, user, perms)
				: vfs.mknode(dirId, req.name, (*newFileKind).fsId, (*newFileKind).nodeType, user, perms);
		if (!maybeNodeId) {
			return Error{maybeNodeId.getError()};
		}

		auto const nodeId = *maybeNodeId;
		auto maybeFile = vfs.open(user, nodeId, modeToOp(req.mode));
		if (!maybeFile) {  // The file can not be opened as asked: do not leave it behind.
			vfs.unlink(user, dirId, req.name);
			return Error{maybeFile.getError()};
		}

		auto const maybeStats = maybeFile.unwrap().stat();
		if (!maybeStats) {
			vfs.unlink(user, dirId, req.name);
			return Error{maybeStats.getError()};
		}

		sessionHandler.removeEntryByFid(req.fid);
		sessionHandler.hashFid(req.fid, SessionProtocolHandler::FidEntry{nodeId, dirId});
		sessionHandler.addOpened(req.fid, maybeFile.moveResult());
		if ((openMode & styxe::OpenMode::RCLOSE) != 0) {  // The creator may remove what it created
			sessionHandler.removeOnClunk(req.fid);
		}

		return Ok(nodeToQid(nodeId, *maybeStats));
	}

	MaybeTransition operator()(styxe::Request::Create const& req) {
		auto const maybeQid = createInFid(req);
		if (!maybeQid) {
			return responseNAK(maybeQid.getError());
		}

		responseWriter << styxe::Response::Create{*maybeQid, 0};
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Remove const& req) {
		auto maybeOk = requiresNode(req.fid, "remove");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, node, user] = *maybeOk;

		// Remove clunks the fid, even if the file could not be removed.
		sessionHandler.removeOpened(req.fid);
		sessionHandler.removeEntryByFid(req.fid);

		if (fidEntry.isRoot()) {  // The attached root has no directory to be removed from
			return responseNAK(GenericError::PERM, "remove: root");
		}

		auto const maybeName = sessionHandler.linkName(fidEntry);
		if (!maybeName) {  // Another session removed the link
			return responseNAK(GenericError::NOENT, "remove");
		}

		auto& vfs = sessionHandler.vfs();
		auto result = vfs.unlink(user, fidEntry.parentId, *maybeName);
		if (!result) {
			return responseNAK(result.getError());
		}

		responseWriter << styxe::Response::Remove{};
		return responseOk();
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

			auto const isDir = (stat.mode & static_cast<uint32>(styxe::DirMode::DIR)) != 0;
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
					if (!maybeDir || !(*maybeDir).userCan(user, kasofs::Permissions::WRITE)) {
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

		responseWriter << styxe::Response::WStat{};
		return responseOk();
	}


	/// 9P2000.u create: special files, which the extension string describes, are not served.
	MaybeTransition operator()(styxe::_9P2000U::Request::Create const& req) {
		constexpr auto SpecialFile = static_cast<uint32>(styxe::DirMode::SYMLINK) |
									 static_cast<uint32>(styxe::DirMode::DEVICE) |
									 static_cast<uint32>(styxe::DirMode::NAMEDPIPE) |
									 static_cast<uint32>(styxe::DirMode::SOCKET);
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
		for (auto name : path) {
			if (walked.nqids >= styxe::kMaxWalkElements) {
				return makeError(GenericError::INVAL, "walk: too many path elements");
			}

			auto const isParent = kasofs::Vfs::kParentDir.equals(name);
			if (isParent && currentId == treeId) {
				auto const maybeNode = vfs.nodeById(currentId);
				if (!maybeNode) {
					return makeError(GenericError::NOENT, "walk");
				}
				walked.qids[walked.nqids++] = nodeToQid(currentId, *maybeNode);
				parentId = currentId;
				continue;
			}

			StringView const segment[] = {name};
			auto const previousId = currentId;
			auto step = vfs.walk(user, currentId, segment,
								 [&walked, &currentId] (kasofs::Entry entry, kasofs::INode const& node) {
									currentId = entry.nodeId;
									walked.qids[walked.nqids++] = nodeToQid(entry.nodeId, node);
								 });
			if (!step) {
				return step.moveError();
			}

			if (isParent) {  // Moved up: the parent of a directory is where it is linked from
				parentId = (currentId == treeId)
						? treeId
						: vfs.parentOf(currentId).orElse(currentId);
			} else if (!kasofs::Vfs::kThisDir.equals(name)) {
				parentId = previousId;
			}
		}

		return Ok(SessionProtocolHandler::FidEntry{currentId, parentId});
	}


	/// Walk from 'fid' along the path and open the file reached: the walk and open of 9P2000.e short IO.
	apsio::Result<kasofs::File>
	walkAndOpen(styxe::Fid fid, styxe::WalkPath const& path, kasofs::Permissions op) {
		auto const maybeEntry = sessionHandler.entryByFid(fid);
		if (!maybeEntry) {
			return makeError(GenericError::BADF, "short IO: not attached fid");
		}

		styxe::Response::Walk walked{0, {}};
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
		auto const negotiatedPayload = sessionHandler.parser().maxMessageSize() - styxe::headerSize();
		auto const capacity = std::min<size_t>(MaxShortReadSize, negotiatedPayload - sizeof(uint32));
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

		responseWriter << styxe::_9P2000E::Response::ShortRead{wrapMemory(data, bytesRead)};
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

		responseWriter << styxe::_9P2000E::Response::ShortWrite{narrow_cast<styxe::size_type>(*written)};
		return responseOk();
	}


	//------------------------------------------------------------------------------------------------------------------
	// 9P2000.L: Linux file operations. Walk, read, write, clunk, remove and flush are the base protocol's.
	//------------------------------------------------------------------------------------------------------------------

	auto responseNAK(uint32 errorCode, StringView message) { return error(mv(sessionHandler), errorCode, message); }

	MaybeTransition operator()(styxe::_9P2000L::Request::LOpen const& req) {
		auto const maybeQid = openFid(styxe::Request::Open{req.fid, openModeOf(req.flags)});
		if (!maybeQid) {
			return responseNAK(maybeQid.getError());
		}

		responseWriter << styxe::_9P2000L::Response::LOpen{{*maybeQid, 0}};
		return responseOk();
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::LCreate const& req) {
		auto const maybeQid = createInFid(styxe::Request::Create{req.fid, req.name, req.mode & 0777,
																 openModeOf(req.flags)});
		if (!maybeQid) {
			return responseNAK(maybeQid.getError());
		}

		responseWriter << styxe::_9P2000L::Response::LCreate{{*maybeQid, 0}};
		return responseOk();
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

		auto& vfs = sessionHandler.vfs();
		auto const maybeId = vfs.createDirectory(dirEntry.nodeId, req.name, user, kasofs::FilePermissions{req.mode & 0777});
		if (!maybeId) {
			return responseNAK(maybeId.getError());
		}

		auto const maybeNode = vfs.nodeById(*maybeId);
		if (!maybeNode) {
			return responseNAK(GenericError::IO, "mkdir");
		}

		responseWriter << styxe::_9P2000L::Response::MkDir{nodeToQid(*maybeId, *maybeNode)};
		return responseOk();
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::GetAttr const& req) {
		auto maybeOk = requiresNode(req.fid, "getattr");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		styxe::_9P2000L::Response::GetAttr attr{};
		attr.qid = nodeToQid(entry.nodeId, node);
		attr.valid = styxe::_9P2000L::AttributesMask::GET_BASIC;
		attr.mode = (kasofs::isDirectory(node) ? Linux::DirectoryMode : Linux::RegularMode)
				| (node.permissions.value & 0777);
		attr.uid = node.owner.uid;
		attr.gid = node.owner.gid;
		attr.nlink = node.nLinks;
		attr.size = node.dataSize;
		attr.blksize = Linux::BlockSize;
		attr.blocks = (node.dataSize + 511) / 512;
		attr.atime_sec = node.atime;
		attr.mtime_sec = node.mtime;
		attr.ctime_sec = node.mtime;  // Status changes are not tracked

		responseWriter << attr;
		return responseOk();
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
		if (changesTimes && !isOwner && !node.userCan(user, kasofs::Permissions::WRITE)) {  // Touch needs write
			return responseNAK(GenericError::ACCES, "setattr: times");
		}

		auto& vfs = sessionHandler.vfs();
		if (sets(Mask::SET_SIZE) && req.size != node.dataSize) {
			if (kasofs::isDirectory(node)) {
				return responseNAK(GenericError::ISDIR, "setattr: size");
			}

			auto resized = vfs.open(user, entry.nodeId, kasofs::Permissions::WRITE)
					.then([&req](kasofs::File&& file) { return file.truncate(req.size); });
			if (!resized) {
				return responseNAK(resized.getError());
			}
		}

		if (sets(Mask::SET_MODE) || changesTimes) {
			auto maybeNode = vfs.nodeById(entry.nodeId);  // As it is now: resizing changed it
			if (!maybeNode) {
				return responseNAK(GenericError::NOENT, "setattr");
			}

			auto updated = *maybeNode;
			auto const now = static_cast<uint32>(time(nullptr));
			if (sets(Mask::SET_MODE)) updated.permissions = kasofs::FilePermissions{req.mode & 0777};
			if (sets(Mask::SET_ATIME)) {
				updated.atime = sets(Mask::SET_ATIME_SET) ? static_cast<uint32>(req.atime_sec) : now;
			}
			if (sets(Mask::SET_MTIME)) {
				updated.mtime = sets(Mask::SET_MTIME_SET) ? static_cast<uint32>(req.mtime_sec) : now;
			}

			auto result = vfs.updateNode(entry.nodeId, updated);
			if (!result) {
				return responseNAK(result.getError());
			}
		}

		responseWriter << styxe::_9P2000L::Response::SetAttr{};
		return responseOk();
	}

	/// Directory entries from the offset, which is the index of the next entry, as many as fit into 'count'.
	MaybeTransition operator()(styxe::_9P2000L::Request::ReadDir const& req) {
		auto maybeOk = requiresNode(req.fid, "readdir");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		if (!kasofs::isDirectory(node)) {
			return responseNAK(GenericError::NOTDIR, "readdir");
		}

		auto& vfs = sessionHandler.vfs();
		auto maybeEntries = vfs.enumerateDirectory(user, entry.nodeId);
		if (!maybeEntries) {
			return responseNAK(maybeEntries.getError());
		}

		// Entries are encoded into a buffer that fits the response: the data's count takes 4 bytes.
		auto const negotiatedPayload = sessionHandler.parser().maxMessageSize() - styxe::headerSize();
		byte buffer[MaxShortReadSize];
		auto const limit = std::min<size_t>({sizeof(buffer), req.count, negotiatedPayload - sizeof(uint32)});
		auto dataWriter = ByteWriter{wrapMemory(buffer, limit)};
		auto encoder = styxe::Encoder{dataWriter};

		uint64 index = 0;
		for (auto const dirEntry : *maybeEntries) {
			index += 1;
			if (index <= req.offset) {
				continue;
			}

			auto const maybeNode = vfs.nodeById(dirEntry.nodeId);
			if (!maybeNode) {
				continue;
			}

			auto const record = styxe::_9P2000L::DirEntry{
					nodeToQid(dirEntry.nodeId, *maybeNode),
					index,  // Offset of the next entry
					kasofs::isDirectory(*maybeNode) ? Linux::DirectoryType : Linux::RegularType,
					dirEntry.name};
			auto const recordSize = 13 + sizeof(uint64) + sizeof(byte) + sizeof(uint16) + dirEntry.name.size();
			if (dataWriter.remaining() < recordSize) {
				break;
			}
			encoder << record;
		}

		responseWriter << styxe::_9P2000L::Response::ReadDir{dataWriter.viewWritten()};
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
		stats.namelen = Linux::MaxNameLength;

		responseWriter << stats;
		return responseOk();
	}

	/// Data is written through as it is written: there is nothing to sync.
	MaybeTransition operator()(styxe::_9P2000L::Request::FSync const& req) {
		auto maybeOk = requiresNode(req.fid, "fsync");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		responseWriter << styxe::_9P2000L::Response::FSync{};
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

		auto result = vfs.unlink(user, dirEntry.nodeId, req.name);
		if (!result) {
			return responseNAK(result.getError());
		}

		responseWriter << styxe::_9P2000L::Response::UnlinkAt{};
		return responseOk();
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
		auto result = renameLink(std::get<2>(*maybeOldDir), oldDirId, req.oldname, newDirId, req.newname);
		if (!result) {
			return responseNAK(result.getError());
		}

		responseWriter << styxe::_9P2000L::Response::RenameAt{};
		return responseOk();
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

		auto result = renameLink(user, entry.parentId, *maybeName, std::get<0>(*maybeNewDir).nodeId, req.name);
		if (!result) {
			return responseNAK(result.getError());
		}

		responseWriter << styxe::_9P2000L::Response::Rename{};
		return responseOk();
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
		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "link: invalid name");
		}

		auto result = sessionHandler.vfs().link(user, req.name, dirEntry.nodeId, targetEntry.nodeId);
		if (!result) {
			return responseNAK(result.getError());
		}

		responseWriter << styxe::_9P2000L::Response::Link{};
		return responseOk();
	}

	/// Advisory locks: one server holds no locks for its clients, so every lock is granted and none conflicts.
	MaybeTransition operator()(styxe::_9P2000L::Request::Lock const& req) {
		auto maybeOk = requiresNode(req.fid, "lock");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		responseWriter << styxe::_9P2000L::Response::Lock{styxe::_9P2000L::LockStatus::SUCCESS};
		return responseOk();
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::GetLock const& req) {
		auto maybeOk = requiresNode(req.fid, "getlock");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		responseWriter << styxe::_9P2000L::Response::GetLock{styxe::_9P2000L::LockType::Unlock,
															 req.start, req.length, req.proc_id, req.client_id};
		return responseOk();
	}

	// The VFS has no symbolic links, device nodes or extended attributes.
	MaybeTransition operator()(styxe::_9P2000L::Request::Symlink const&) {
		return responseNAK(Linux::NotSupported, "symlink: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::MkNode const&) {
		return responseNAK(Linux::NotSupported, "mknod: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::ReadLink const&) {
		return responseNAK(Linux::NotSupported, "readlink: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::XAttrWalk const&) {
		return responseNAK(Linux::NotSupported, "xattrwalk: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::XAttrCreate const&) {
		return responseNAK(Linux::NotSupported, "xattrcreate: not supported");
	}


	/**
	 * Rename a link, replacing a file that has the new name, as rename(2) does. Links can only be renamed within
	 * their directory: moving a file between directories is EXDEV, which clients handle by copying.
	 */
	apsio::Result<void>
	renameLink(kasofs::User user, kasofs::INode::Id oldDirId, StringView oldName,
			   kasofs::INode::Id newDirId, StringView newName) {
		if (!(oldDirId == newDirId)) {
			return makeError(GenericError::XDEV, "rename");
		}
		if (!isValidName(newName)) {
			return makeError(GenericError::INVAL, "rename: invalid name");
		}

		auto& vfs = sessionHandler.vfs();
		auto const maybeSource = vfs.lookup(oldDirId, oldName);
		if (!maybeSource) {
			return makeError(GenericError::NOENT, "rename");
		}
		if (oldName.equals(newName)) {
			return Ok();
		}

		if (auto const maybeTarget = vfs.lookup(newDirId, newName)) {
			auto const maybeSourceNode = vfs.nodeById((*maybeSource).nodeId);
			auto const maybeTargetNode = vfs.nodeById((*maybeTarget).nodeId);
			auto const sourceIsDir = maybeSourceNode && kasofs::isDirectory(*maybeSourceNode);
			auto const targetIsDir = maybeTargetNode && kasofs::isDirectory(*maybeTargetNode);
			if (targetIsDir && !sourceIsDir) {
				return makeError(GenericError::ISDIR, "rename");
			}
			if (!targetIsDir && sourceIsDir) {
				return makeError(GenericError::NOTDIR, "rename");
			}

			auto unlinked = vfs.unlink(user, newDirId, newName);  // A non-empty directory is not replaced
			if (!unlinked) {
				return unlinked.moveError();
			}
		}

		return vfs.rename(user, oldDirId, oldName, newName);
	}


	apsio::Result<std::tuple<SessionProtocolHandler::FidEntry, kasofs::INode, kasofs::User>>
	requiresNode(styxe::Fid fid, StringLiteral tag) {
		auto maybeEntry = sessionHandler.entryByFid(fid);
		if (!maybeEntry) {
			return makeError(GenericError::BADF, tag);
		}

		auto& entry = *maybeEntry;
		auto maybeNode = sessionHandler.vfs().nodeById(entry.nodeId);
		if (!maybeNode) {
			return makeError(GenericError::IO, tag);
		}

		return Ok(std::make_tuple(entry, *maybeNode, sessionHandler.user()));
	}


	StyxeRequestVisiter(styxe::Tag tag, ByteWriter& outputStream, SessionProtocolHandler& handler, kasofs::Vfs& vfs,
						Optional<Server::NodeKind> fileKind)
		: UnauthenticatedRequestVisiter{tag, outputStream, handler, vfs}
		, sessionHandler{handler}
		, newFileKind{fileKind}
	{}


	SessionProtocolHandler&		sessionHandler;
	Optional<Server::NodeKind>	newFileKind;
};


struct SessionStateHandler {

	MaybeTransition operator()(UnversionedSessionHandler& handler) {
		return styxe::parseVersionRequest(messageHeader, payloadStream, handler.maxPayloadSize)
				.then([this, &handler](styxe::Request::Version req) {
					UnversionedRequestVisiter visiter{messageHeader.tag, outputStream, handler, authenticationPolicy};
					return visiter(req);
				});
	}

	MaybeTransition operator()(UnauthenticatedSessionHandler& handler) {
		return handler.parser()
				.parseRequest(messageHeader, payloadStream)
				.then([this, &handler](styxe::RequestMessage const& req) {
					return std::visit(UnauthenticatedRequestVisiter{messageHeader.tag, outputStream, handler, server.vfs()}, req);
				});
	}

	MaybeTransition operator()(SessionProtocolHandler& handler) {
		return handler.parser()
				.parseRequest(messageHeader, payloadStream)
				.then([this, &handler](styxe::RequestMessage&& req) {
					return std::visit(StyxeRequestVisiter{messageHeader.tag, outputStream, handler, server.vfs(),
														  config.newFileKind},
									  req);
				});
	}

	SessionStateHandler(styxe::MessageHeader header,
						ByteReader& input,
						ByteWriter& output,
						Server& s,
						std::shared_ptr<Auth::Policy> policy,
						Server::BaseConfig const& sessionConfig) noexcept
		: messageHeader{header}
		, payloadStream{input}
		, outputStream{output}
		, server{s}
		, authenticationPolicy{mv(policy)}
		, config{sessionConfig}
	{}

	styxe::MessageHeader messageHeader;
	ByteReader& payloadStream;
	ByteWriter& outputStream;

	Server& server;
	std::shared_ptr<Auth::Policy> authenticationPolicy;
	Server::BaseConfig const& config;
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


apsio::Result<void>
AsyncSessionBase::handleRequest(styxe::MessageHeader header, ByteReader& payloadReader, ByteWriter& responseWriter) {
	return std::visit(SessionStateHandler{header, payloadReader, responseWriter, server(), authPolicy(), _config},
					  _protocolHandler)
			.then([this](SessionStateTransition&& response) {
				logHeader(response.responseHeader, "←");
				switchState(mv(response.newHandler));
			});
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
	std::clog << dirGlyph
			<< " [" << std::setw(5) << header.messageSize << "] "
			<< std::visit(MessageTypeNamer{header.type}, _protocolHandler) << ' '
			<< header.tag
			<< '\n';
}
