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
/*******************************************************************************
 * libapsio: conversions between 9P protocol types and kasofs types
 *	@file		src/protocolConvert.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_PROTOCOLCONVERT_HPP
#define APSIO_SRC_PROTOCOLCONVERT_HPP

#include "hostAccounts.hpp"

#include "apsio/types.hpp"

#include <kasofs/kasofs.hpp>
#include <styxe/styxe.hpp>

#include <solace/optional.hpp>
#include <solace/stringView.hpp>

#include <utility>  // std::to_underlying


namespace apsio {
namespace impl {

/// 9P dialect negotiated for a session: the base protocol or one of its extensions.
enum class Dialect : Solace::byte {
	Base,  //!< 9P2000
	Unix,  //!< 9P2000.u: Unix users, extended stat and errno codes
	Erlang,  //!< 9P2000.e: session resumption, short reads and writes
	Linux,  //!< 9P2000.L: Linux file operations and errno codes
};

/**
 * Linux values that 9P2000.L carries: open(2) flags, file types and errno codes. The protocol defines them by their
 * Linux values, whatever the host the server runs on.
 */
struct Linux {
	static constexpr Solace::uint32 AccessMode = 03;  //!< O_ACCMODE
	static constexpr Solace::uint32 WriteOnly = 01;  //!< O_WRONLY
	static constexpr Solace::uint32 ReadWrite = 02;  //!< O_RDWR
	static constexpr Solace::uint32 Truncate = 01000;  //!< O_TRUNC
	static constexpr Solace::uint32 RemoveDirectory = 0x200;  //!< AT_REMOVEDIR of unlinkat(2)
	static constexpr Solace::uint32 DirectoryMode = 0040000;  //!< S_IFDIR
	static constexpr Solace::uint32 RegularMode = 0100000;  //!< S_IFREG
	static constexpr Solace::uint32 SymlinkMode = 0120000;  //!< S_IFLNK
	static constexpr Solace::uint32 NotSupported = 95;  //!< EOPNOTSUPP
	static constexpr Solace::uint32 V9fsMagic = 0x01021997;  //!< Filesystem type of 9P mounts
	static constexpr Solace::uint32 MaxNameLength = 255;
	static constexpr Solace::uint32 BlockSize = 4096;
	static constexpr size_t MaxPathLength = 4096;  //!< PATH_MAX

	/// File type bits of a mode. Special files have those of a regular file, but no permissions.
	static constexpr Solace::uint32
	fileType(kasofs::NodeKind kind) noexcept {
		return (kind == kasofs::NodeKind::Directory) ? DirectoryMode
			 : (kind == kasofs::NodeKind::Symlink) ? SymlinkMode : RegularMode;
	}
};

/// Largest file a 9P2000.e short read returns. Larger files are read with walk, open and read.
inline constexpr size_t MaxShortReadSize = 8192;

/// Largest part of a directory that a 9P2000.L readdir returns. More takes longer to make, and others wait for that.
inline constexpr size_t MaxListingSize = 64 * 1024;

/// Versions with the promises that a client can ask for: that requests are ordered, @see docs/ordered-requests.md, and
/// that it is told of changes, @see docs/change-news.md.
inline constexpr Solace::StringLiteral OrderedVersion{"9P2000.L+ordered"};
inline constexpr Solace::StringLiteral ChangesVersion{"9P2000.L+changes"};
inline constexpr Solace::StringLiteral OrderedChangesVersion{"9P2000.L+ordered+changes"};

/// Name to walk to for news about changes. No file can have it.
inline constexpr Solace::StringLiteral ChangesName{"/changes"};

/// Bit of the masks of getattr: the client asks to be told of changes of the file, and the server agrees.
inline constexpr Solace::uint64 WatchAttribute = Solace::uint64{1} << 63;

/// A version the server speaks: one of the 9P2000 dialects.
struct NegotiatedVersion {
	Solace::StringView	version;
	Dialect				dialect{Dialect::Base};
	Solace::StringView	announced{version};  //!< What the client is told: the version, and promises that it has asked for
	bool				tellsChanges{false};
};

/// 9P wstat leaves a field unchanged when all of its bits are set, or when a string is empty.
template <typename T>
constexpr bool
isDontTouch(T value) noexcept {
	return value == static_cast<T>(~T{0});
}

constexpr bool
isDontTouch(styxe::Qid const& qid) noexcept {
	return isDontTouch(qid.path) && isDontTouch(qid.version) && isDontTouch(qid.type);
}

kasofs::Permissions modeToOp(styxe::OpenMode mode) noexcept;

/// A name that a client may give to a new or renamed file: one path element.
bool isValidName(Solace::StringView name) noexcept;

styxe::QidType mapType(kasofs::INode const& inode) noexcept;

/**
 * Qid of a node. Its path must be unique among the files of the server: it is made of the node's id, which the
 * VFS never reuses, rather than of data of the node's driver, which several drivers can repeat.
 * A file of a mounted tree has a node only while it is used, so its own identity counts, together with its driver.
 * The first bit tells the two kinds apart: the VFS makes far fewer nodes than it would take to set it.
 */
styxe::Qid nodeToQid(kasofs::INode::Id id, kasofs::INode const& inode) noexcept;

Solace::uint32 kasofsPermissionsTo9pMode(kasofs::INode const& inode) noexcept;

inline constexpr styxe::Qid
authQid() noexcept {
	return styxe::Qid{0, 0, std::to_underlying(styxe::QidType::AUTH)};
}

/// Stat record of a node. Its owner and group names are views into 'names', valid until that is asked again.
styxe::Stat nodeStats(kasofs::Vfs const& vfs, kasofs::Entry entry, kasofs::INode const& inode, OwnerNames& names);

/// 9P2000.u stat record: the base record plus numeric owner ids. Special files are not served: no extension.
styxe::_9P2000U::StatEx unixStats(styxe::Stat const& stats, kasofs::INode const& inode) noexcept;

/// 9P open mode of Linux open(2) flags.
styxe::OpenMode openModeOf(Solace::uint32 flags) noexcept;

/**
 * Select the version to speak for a client's proposal. An extension that is proposed and served is selected;
 * any other "9P2000…" proposal falls back to the base protocol, as 9P allows; anything else is unknown.
 */
Solace::Optional<NegotiatedVersion> selectProtocol(Solace::StringView requestedVersion) noexcept;

/// Errno code of an error, for the dialects that report one. Errors that carry no errno are I/O errors.
Solace::uint32 errnoOf(Error const& error) noexcept;

/// The uid of a request, unless the client chose not to give one.
inline Solace::Optional<Solace::uint32>
claimedUid(Solace::uint32 uid) noexcept {
	return uid == styxe::_9P2000U::kNonUid ? Solace::Optional<Solace::uint32>{Solace::none}
										   : Solace::Optional<Solace::uint32>{uid};
}

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_PROTOCOLCONVERT_HPP
