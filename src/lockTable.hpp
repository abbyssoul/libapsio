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

#include <kasofs/vfs.hpp>
#include <styxe/9p.hpp>

#include <chrono>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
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

	using TimePoint = std::chrono::steady_clock::time_point;

	/**
	 * How long a lock is kept for a client whose session has ended. Clients rely on it, see docs/kept-locks.md: do not
	 * make it shorter.
	 */
	static constexpr std::chrono::seconds KeepTime{30};

	/// Limits the memory for locks of clients that may never come back. Those over it are released at once.
	static constexpr size_t MaxKept = 4096;

	/// Flags of Tlock that are not in 9P2000.L, see docs/kept-locks.md. Servers that do not know them ignore them.
	static constexpr Solace::uint32 KeepFlag = 4;	 //!< Keep the lock if the connection ends
	static constexpr Solace::uint32 RecentFlag = 8;	 //!< The client has heard from the server less than KeepTime ago

	/**
	 * Who holds a lock: a process of a client. Clients name themselves, so an owner is only valid in its session. But
	 * one who can return has a name that nobody else has, and is the same in all sessions of the user.
	 */
	struct Owner {
		SessionId		session;
		Solace::uint32	processId;
		std::string		clientId;
		kasofs::User	user{0, 0};
		bool			canReturn{false};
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
		Solace::uint64		path{0};  //!< Of the file's qid. Unlike the node's id, it is the same after a restart
	};

	/// Most requests that can wait for locks of one file: each lock that is released is compared with all of them.
	static constexpr size_t MaxWaits = 256;

	/// Who waits for a lock.
	struct Waiter {
		/// The lock could be taken now. Others may be told as well, so it can be gone. Nothing may be done at once.
		virtual void onLockFree() noexcept = 0;

	protected:
		~Waiter() = default;
	};

	/// While this exists, a waiter is told when a lock can be taken.
	class Wait {
	public:
		/// @throws std::bad_alloc if there is no memory to take note of it. @see hasRoomToWait
		Wait(LockTable& table, Lock wanted, Waiter& waiter);
		~Wait();

		Wait(Wait const&)			  = delete;
		Wait& operator= (Wait const&) = delete;

		Lock const& wanted() const noexcept { return _wanted; }

	private:
		friend struct LockTable;

		LockTable& _table;
		Lock	   _wanted;
		Waiter&	   _waiter;
	};

	explicit LockTable(TimePoint now = {}) noexcept
		: _startedAt{now}
	{}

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

	size_t size() const noexcept { return _totalLocks; }

	/// Whether one more request can wait for locks of a file.
	bool hasRoomToWait(kasofs::INode::Id nodeId) const noexcept;

	/**
	 * The session of a fid ends. If all its locks are of owners who can return, they are kept for a while. Otherwise,
	 * or without memory, they stay as they are, to be released with the fid.
	 * @param hold Keeps the node as long as the locks. It is only taken if they are kept.
	 */
	void
	keep(SessionId session, styxe::Fid fid, kasofs::Vfs::Hold& hold, TimePoint now) noexcept;

	/**
	 * Give a lock back to an owner who has returned.
	 * @param isRecent Whether the owner had it less than KeepTime ago, @see RecentFlag
	 * @return False if somebody else could have had a conflicting lock since then.
	 */
	Result<bool>
	reclaim(Lock wanted, size_t maxLocks, bool isRecent, TimePoint now);

	/// Whether clients of an earlier server can come back. Only then the path of a lock matters.
	bool isStarting(TimePoint now) const noexcept { return now < _startedAt + KeepTime; }

	/// To be called for each lock that was taken, but not for those given back. @see reclaim
	void
	noteTaken(Lock const& taken, TimePoint now) noexcept;

	/// Release locks that were kept for long enough.
	void
	expire(TimePoint now) noexcept;

	/// When to call expire next, or nothing if no locks are kept.
	std::optional<TimePoint>
	nextExpiry() const noexcept;

	/// Release all locks that are kept: nobody can return any more.
	void
	releaseKept() noexcept;

private:
	/// Locks of one fid of a session that has ended.
	struct Kept {
		SessionId			session;
		styxe::Fid			fid;
		Solace::uint64		node;
		size_t				count{0};
		TimePoint			until;
		kasofs::Vfs::Hold	hold;
	};

	struct FidKey {
		SessionId	session;
		styxe::Fid	fid;

		constexpr bool operator== (FidKey const&) const noexcept = default;
	};

	struct FidKeyHash {
		size_t operator() (FidKey key) const noexcept {
			return std::hash<SessionId>{}(key.session) ^ (std::hash<styxe::Fid>{}(key.fid) * 2654435761U);
		}
	};

	static Solace::uint64
	nodeKey(kasofs::INode::Id id) noexcept { return (Solace::uint64{id.gen} << 32) | id.index; }

	size_t
	countOf(SessionId session) const noexcept;

	void
	decrementSessionCount(SessionId session, size_t count) noexcept;

	/// @param current A session whose count is not erased when it gets to zero, or 0.
	Result<void>
	releaseIn(std::vector<Lock>& locks, Range range, Owner const& owner, size_t maxLocks, SessionId current);

	/// Whether the owner has locks on all of a range, that are as strong as wanted.
	bool
	isHeld(Lock const& wanted) const noexcept;

	/// Locks in a range of a node were released: tell those who can have them now, in the order in which they came.
	void tellWaiters(Solace::uint64 node, Range released) const noexcept;

	/// Release what a session has locked in a node through a fid. Returns how many locks that were.
	size_t
	releaseThrough(Solace::uint64 node, SessionId session, styxe::Fid fid) noexcept;

	std::unordered_map<Solace::uint64, std::vector<Lock>>		_byNode;
	std::unordered_map<SessionId, size_t>						_sessionCounts;
	std::unordered_map<FidKey, std::vector<Solace::uint64>, FidKeyHash>	_fidNodes;
	size_t														_totalLocks{0};
	SessionId													_nextSession{1};
	std::unordered_map<Solace::uint64, std::vector<Wait const*>>		_waits{};

	std::deque<Kept>											_kept{};  //!< In the order in which they expire
	size_t														_keptCount{0};  //!< At most so many locks

	/// What was locked since the start, by path, for as long as clients of an earlier server can come back.
	std::unordered_map<Solace::uint64, std::vector<Lock>>		_taken{};
	size_t														_takenCount{0};
	bool														_hasMissedSome{false};
	TimePoint													_startedAt;
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_LOCKTABLE_HPP
