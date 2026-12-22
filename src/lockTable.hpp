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
#ifndef APSIO_SRC_LOCKTABLE_HPP
#define APSIO_SRC_LOCKTABLE_HPP

#include "apsio/types.hpp"

#include <kasofs/vinode.hpp>
#include <styxe/9p.hpp>

#include <string>
#include <vector>


namespace apsio {
namespace impl {

/**
 * Advisory byte-range locks that the clients of a server hold on its files, as POSIX record locks: a process may
 * lock any range of a file, its own locks never conflict, and a new lock replaces what it held in the range.
 *
 * One table is shared by all sessions of a server, which run on a single thread.
 */
struct LockTable {
	using SessionId = Solace::uint64;

	/// Who holds a lock: a process of a client. Clients name themselves, so an owner is only valid in its session.
	struct Owner {
		SessionId		session;
		Solace::uint32	processId;
		std::string		clientId;
	};

	/// A range of bytes, both ends included.
	struct Range {
		Solace::uint64	first;
		Solace::uint64	last;
	};

	struct Lock {
		kasofs::INode::Id	nodeId;
		Range				range;
		bool				isExclusive{false};
		Owner				owner;
		styxe::Fid			fid;  //!< The lock is released when the fid it was taken through is clunked
	};

	/// Range of a 9P lock request, where no length means up to the end of the file, however it grows.
	static Result<Range>
	makeRange(Solace::uint64 start, Solace::uint64 length) noexcept;

	/// Identify a session to the table. Ids are not reused.
	SessionId newSession() noexcept { return _nextSession++; }

	/// A lock of another owner that keeps the given one from being taken, or nullptr.
	Lock const*
	findConflict(Lock const& wanted) const noexcept;

	/**
	 * Take a lock.
	 * @param wanted The lock to take.
	 * @param maxLocks Number of locks a session may hold.
	 * @return True if the lock was taken, false if it conflicts with another owner's, or an error if the session
	 * holds too many locks.
	 */
	Result<bool>
	acquire(Lock wanted, size_t maxLocks);

	/// Release the owner's locks in a range of the node. Fails if that splits a lock and the session has too many.
	Result<void>
	release(kasofs::INode::Id nodeId, Range range, Owner const& owner, size_t maxLocks);

	/// Release every lock taken through a fid.
	void
	releaseFid(SessionId session, styxe::Fid fid) noexcept;

	size_t size() const noexcept { return _locks.size(); }

private:
	size_t
	countOf(SessionId session) const noexcept;

	std::vector<Lock>	_locks;
	SessionId			_nextSession{1};
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_LOCKTABLE_HPP
