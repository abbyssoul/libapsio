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
#include "protocolConvert.hpp"

#include <solace/posixErrorDomain.hpp>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace /*anonymous*/ {

/**
 * What a client is told, for each set of promises: that requests are ordered, @see docs/ordered-requests.md, that it is
 * told of changes, @see docs/change-news.md, and of what it has made, @see docs/lost-answers.md.
 */
constexpr StringLiteral VersionsWithPromises[] = {
	"9P2000.L",
	"9P2000.L+ordered",
	"9P2000.L+changes",
	"9P2000.L+ordered+changes",
	"9P2000.L+creations",
	"9P2000.L+ordered+creations",
	"9P2000.L+changes+creations",
	"9P2000.L+ordered+changes+creations",
};

/// Tell whether a client asks for a promise: "9P2000.L+a+b" asks for 'a' and 'b'.
bool
asksForPromise(StringView requestedVersion, StringView promise) noexcept {
	auto isAsked = false;
	requestedVersion.split('+', [&](StringView part) { isAsked = isAsked || part == promise; });
	return isAsked;
}

}  // namespace


kasofs::Permissions
apsio::impl::modeToOp(styxe::OpenMode mode) noexcept {
	switch (mode.mode & 0x03) {
	case styxe::OpenMode::READ:  return kasofs::Permissions::READ;
	case styxe::OpenMode::WRITE: return kasofs::Permissions::WRITE;
	case styxe::OpenMode::RDWR:  return kasofs::Permissions::READ | kasofs::Permissions::WRITE;
	case styxe::OpenMode::EXEC:  return kasofs::Permissions::EXEC;
	default:
		return 0;
	}
}


bool
apsio::impl::isValidName(StringView name) noexcept {
	return !name.empty() && !name.equals(".") && !name.equals("..") && !name.contains('/');
}


styxe::QidType
apsio::impl::mapType(kasofs::INode const& inode) noexcept {
	switch (inode.kind) {
	case kasofs::NodeKind::Directory: return styxe::QidType::DIR;
	case kasofs::NodeKind::Symlink: return styxe::QidType::LINK;
	case kasofs::NodeKind::File:
	case kasofs::NodeKind::Special: break;
	}

	return styxe::QidType::FILE;
}


styxe::Qid
apsio::impl::nodeToQid(kasofs::INode::Id id, kasofs::INode const& inode) noexcept {
	constexpr auto FileIdBits = 56;
	auto const path = (inode.fileId == 0)
			? (static_cast<uint64>(id.gen) << 32) | id.index
			: (uint64{1} << 63) | ((uint64{inode.fsTypeId} & 0x7F) << FileIdBits)
					| (inode.fileId & ((uint64{1} << FileIdBits) - 1));

	return styxe::Qid{
		path,
		inode.version,
		std::to_underlying(mapType(inode))
	};
}


uint32
apsio::impl::kasofsPermissionsTo9pMode(kasofs::INode const& inode) noexcept {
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


styxe::Stat
apsio::impl::nodeStats(kasofs::Vfs const& vfs, kasofs::Entry entry, kasofs::INode const& inode, OwnerNames& names) {
	styxe::Stat stats;

	stats.qid = nodeToQid(entry.nodeId, inode);
	stats.type = inode.fsTypeId;       //!< server type (for kernel use)
	stats.dev = inode.nodeTypeId;      //!< server subtype (for kernel use)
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


styxe::_9P2000U::StatEx
apsio::impl::unixStats(styxe::Stat const& stats, kasofs::INode const& inode) noexcept {
	styxe::_9P2000U::StatEx extended;
	static_cast<styxe::Stat&>(extended) = stats;
	extended.extension = StringView{};
	extended.n_uid = inode.owner.uid;
	extended.n_gid = inode.owner.gid;
	extended.n_muid = inode.owner.uid;  // Modifications are not tracked: report the owner
	extended.size = styxe::DirListingWriter::sizeStat(extended);

	return extended;
}


styxe::OpenMode
apsio::impl::openModeOf(uint32 flags) noexcept {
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


Optional<NegotiatedVersion>
apsio::impl::selectProtocol(StringView requestedVersion) noexcept {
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
		auto const tellsCreations = asksForPromise(requestedVersion, "creations");
		auto const announced = VersionsWithPromises[(isOrdered ? 1U : 0U) | (tellsChanges ? 2U : 0U)
													| (tellsCreations ? 4U : 0U)];
		return NegotiatedVersion{version, Dialect::Linux, announced, tellsChanges, tellsCreations};
	}
	if (requestedVersion.startsWith(styxe::kProtocolVersion)) {
		return NegotiatedVersion{styxe::kProtocolVersion, Dialect::Base};
	}

	return none;
}


uint32
apsio::impl::errnoOf(Error const& error) noexcept {
	auto const value = error.value();
	return (error.domain() == SystemCategory && value > 0)
			? static_cast<uint32>(value)
			: static_cast<uint32>(GenericError::IO);
}
