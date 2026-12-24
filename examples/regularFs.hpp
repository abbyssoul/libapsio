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
#pragma once
#ifndef APSIO_EXAMPLES_REGULARFS_HPP
#define APSIO_EXAMPLES_REGULARFS_HPP

#include <kasofs/kasofs.hpp>

#include <solace/posixErrorDomain.hpp>

#include <cstdio>
#include <limits>
#include <memory>
#include <string>
#include <unordered_map>

#include <sys/stat.h>
#include <sys/types.h>


#ifdef _WIN32
// Plain stat() and fseek() of Windows can not handle files of 2 GiB and more
using FileStatus = struct _stat64;
using FileOffset = __int64;
inline int statusOf(char const* path, FileStatus& status) noexcept { return _stat64(path, &status); }
inline int seekTo(FILE* file, FileOffset offset) noexcept { return _fseeki64(file, offset, SEEK_SET); }
#else
using FileStatus = struct stat;
using FileOffset = off_t;
inline int statusOf(char const* path, FileStatus& status) noexcept { return stat(path, &status); }
inline int seekTo(FILE* file, FileOffset offset) noexcept { return fseeko(file, offset, SEEK_SET); }
#endif


/**
 * VFS driver to serve *regular* system files, read-only.
 */
struct RegularFS final : public kasofs::Filesystem {

	struct CloseFile {
		void operator() (FILE* file) const noexcept { fclose(file); }  // Only read from: no error can lose data
	};
	using FileHandle = std::unique_ptr<FILE, CloseFile>;

	// Filesystem interface
	kasofs::FilePermissions defaultFilePermissions(NodeType) const noexcept override { return {0444}; }

	kasofs::Result<kasofs::INode>
	createNode(NodeType type, kasofs::User owner, kasofs::FilePermissions perms) override {
		kasofs::INode node{type, owner, perms};
		node.vfsData = _nextNodeId++;

		return Solace::Ok(Solace::mv(node));
	}

	kasofs::Result<void> destroyNode(kasofs::INode& node) override {
		_paths.erase(node.vfsData);
		return Solace::Ok();
	}

	kasofs::Result<OpenFID>
	open(kasofs::INode& node, kasofs::Permissions op) override {
		if (op.can(kasofs::Permissions::WRITE)) {
			return makeError(Solace::GenericError::ROFS, "open");
		}

		auto const path = _paths.find(node.vfsData);
		if (path == _paths.end()) {
			return makeError(Solace::GenericError::NOENT, "open: node name not bound");
		}

		auto file = FileHandle{fopen(path->second.c_str(), "rb")};
		if (!file) {
			return Solace::makeErrno("open");
		}

		OpenFID fileId = _nextOpenId++;
		_openFiles.emplace(fileId, Solace::mv(file));

		return Solace::Ok(fileId);
	}

	kasofs::Result<size_type>
	read(OpenFID streamId, kasofs::INode&, size_type offset, Solace::MutableMemoryView dest) override {
		auto const it = _openFiles.find(streamId);
		if (it == _openFiles.end()) {
			return makeError(Solace::GenericError::BADF, "read");
		}
		if (offset > static_cast<size_type>(std::numeric_limits<FileOffset>::max())) {
			return makeError(Solace::GenericError::INVAL, "read: offset");
		}

		auto* const file = it->second.get();
		if (seekTo(file, static_cast<FileOffset>(offset)) != 0) {
			return Solace::makeErrno("read: seek");
		}

		size_type bytesRead = fread(dest.dataAddress(), 1, dest.size(), file);
		if (ferror(file)) {
			auto error = Solace::makeErrno("read");
			clearerr(file);
			return error;
		}

		return Solace::Ok(bytesRead);
	}


	kasofs::Result<size_type>
	write(OpenFID, kasofs::INode&, size_type, Solace::MemoryView) override {
		return makeError(Solace::GenericError::ROFS, "write");
	}


	/// Reads are given their offset: a position only has to be worked out for them.
	kasofs::Result<size_type>
	seek(OpenFID, kasofs::INode&, size_type offset, SeekDirection direction) override {
		if (direction != SeekDirection::FromStart) {
			return makeError(Solace::GenericError::INVAL, "seek: only from the start");
		}

		return Solace::Ok(offset);
	}


	kasofs::Result<void>
	close(OpenFID streamId, kasofs::INode&) override {
		_openFiles.erase(streamId);
		return Solace::Ok();
	}


	/// Make a node stand for the file at the given path, with the file's owner, times, size and read permissions.
	kasofs::Result<void>
	bind(std::string path, kasofs::INode& node) {
		FileStatus fileStats;
		if (statusOf(path.c_str(), fileStats) != 0) {
			return Solace::makeErrno("bind");
		}

		node.atime = fileStats.st_atime;
		node.mtime = fileStats.st_mtime;
		node.dataSize = fileStats.st_size;
		node.owner = kasofs::User{static_cast<Solace::uint32>(fileStats.st_uid),
								  static_cast<Solace::uint32>(fileStats.st_gid)};
		node.permissions = kasofs::FilePermissions{static_cast<Solace::uint32>(fileStats.st_mode & 0444)};
		_paths.insert_or_assign(node.vfsData, Solace::mv(path));

		return Solace::Ok();
	}

private:

	kasofs::INode::VfsData	_nextNodeId{0};
	OpenFID					_nextOpenId{0};

	std::unordered_map<kasofs::INode::VfsData, std::string>	_paths;
	std::unordered_map<OpenFID, FileHandle>					_openFiles;
};

#endif  // APSIO_EXAMPLES_REGULARFS_HPP
