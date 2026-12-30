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
#include "lockTable.hpp"
#include "outOfMemory.hpp"

#include <solace/posixErrorDomain.hpp>
#include <solace/utils.hpp>  // mv

#include <algorithm>
#include <limits>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace /*anonymous*/ {

constexpr bool
overlaps(LockTable::Range lhs, LockTable::Range rhs) noexcept {
	return lhs.first <= rhs.last && rhs.first <= lhs.last;
}

/// Whether the one who has a lock is the same as another owner.
bool
isSame(LockTable::Owner const& holder, LockTable::Owner const& other) noexcept {
	return holder.processId == other.processId && holder.clientId == other.clientId
			&& (holder.session == other.session || (holder.canReturn && holder.user == other.user));
}

bool
conflicts(LockTable::Lock const& held, LockTable::Lock const& wanted) noexcept {
	return (held.isExclusive || wanted.isExclusive)
			&& overlaps(held.range, wanted.range)
			&& !isSame(held.owner, wanted.owner);
}

}  // anonymous namespace


apsio::Result<LockTable::Range>
LockTable::makeRange(uint64 start, uint64 length) noexcept {
	constexpr auto const EndOfFile = std::numeric_limits<uint64>::max();
	if (length == 0) {
		return Ok(Range{start, EndOfFile});
	}
	if (length - 1 > EndOfFile - start) {
		return makeError(GenericError::INVAL, "lock: range");
	}

	return Ok(Range{start, start + (length - 1)});
}


LockTable::Lock const*
LockTable::findConflict(Lock const& wanted) const noexcept {
	auto const nodeIt = _byNode.find(nodeKey(wanted.nodeId));
	if (nodeIt == _byNode.end()) {
		return nullptr;
	}

	auto const& locks = nodeIt->second;
	auto const it = std::ranges::find_if(locks, [&wanted](Lock const& held) noexcept {
		return conflicts(held, wanted);
	});

	return (it == locks.end()) ? nullptr : &*it;
}


apsio::Result<bool>
LockTable::acquire(Lock wanted, size_t maxLocks) {
	if (findConflict(wanted)) {
		return Ok(false);
	}

	auto const session = wanted.owner.session;
	if (countOf(session) >= maxLocks) {
		return makeError(SystemErrors::NoLock, "lock: too many locks");
	}

	auto const key = nodeKey(wanted.nodeId);
	auto const fidKey = FidKey{session, wanted.fid};

	// Allocate all map entries and vector capacity before mutating anything.
	auto& nodeLocks = _byNode[key];
	nodeLocks.reserve(nodeLocks.size() + 2);  // The new lock and one that may be split
	auto& sessionCount = _sessionCounts[session];
	auto& fidNodes = _fidNodes[fidKey];
	auto const isNewFidNode = (std::ranges::find(fidNodes, key) == fidNodes.end());
	if (isNewFidNode) {
		fidNodes.reserve(fidNodes.size() + 1);
	}

	// Sharing what the same owner had for itself lets others have it too
	auto const range	   = wanted.range;
	auto const isDowngrade = !wanted.isExclusive && _waits.contains(key) &&
							 std::ranges::any_of(nodeLocks, [&wanted](Lock const& held) noexcept {
								 return held.isExclusive && overlaps(held.range, wanted.range);
							 });

	auto released = releaseIn(nodeLocks, wanted.range, wanted.owner, maxLocks, session);
	if (!released) {
		if (nodeLocks.empty()) {
			_byNode.erase(key);
		}
		if (sessionCount == 0) {
			_sessionCounts.erase(session);
		}
		if (fidNodes.empty()) {
			_fidNodes.erase(fidKey);
		}
		return released.moveError();
	}

	// Everything below is already reserved and cannot allocate.
	nodeLocks.emplace_back(mv(wanted));
	sessionCount += 1;
	_totalLocks += 1;
	if (isNewFidNode) {
		fidNodes.push_back(key);
	}
	if (isDowngrade) {
		tellWaiters(key, range);
	}

	return Ok(true);
}


apsio::Result<void>
LockTable::release(kasofs::INode::Id nodeId, Range range, Owner const& owner, size_t maxLocks) {
	auto const nodeIt = _byNode.find(nodeKey(nodeId));
	if (nodeIt == _byNode.end()) {
		return Ok();
	}

	auto result = releaseIn(nodeIt->second, range, owner, maxLocks, 0);
	if (result && nodeIt->second.empty()) {
		_byNode.erase(nodeIt);
	}
	if (result) {
		tellWaiters(nodeKey(nodeId), range);
	}

	return result;
}


apsio::Result<void>
LockTable::releaseIn(std::vector<Lock>& locks, Range range, Owner const& owner, size_t maxLocks, SessionId current) {
	auto const isAffected = [&](Lock const& held) noexcept {
		return overlaps(held.range, range) && isSame(held.owner, owner);
	};

	// Locks of one owner do not overlap: at most one of them extends past both ends of the range.
	auto const split = std::ranges::find_if(locks, [&](Lock const& held) noexcept {
		return isAffected(held) && held.range.first < range.first && held.range.last > range.last;
	});
	if (split != locks.end()) {
		auto const holder = split->owner.session;
		if (countOf(holder) >= maxLocks) {
			return makeError(SystemErrors::NoLock, "lock: too many locks");
		}

		auto rest = *split;
		rest.range.first = range.last + 1;
		auto const index = split - locks.begin();
		locks.emplace_back(mv(rest));  // Before the lock is made shorter, as this needs memory
		locks[static_cast<size_t>(index)].range.last = range.first - 1;
		_sessionCounts[holder] += 1;
		_totalLocks += 1;
		return Ok();
	}

	auto const isCovered = [&](Lock const& held) noexcept {
		return isAffected(held) && held.range.first >= range.first && held.range.last <= range.last;
	};
	for (auto const& held : locks) {
		if (!isCovered(held)) {
			continue;
		}
		_totalLocks -= 1;
		if (held.owner.session == current) {
			_sessionCounts[current] -= 1;
		} else {
			decrementSessionCount(held.owner.session, 1);
		}
	}
	std::erase_if(locks, isCovered);

	for (auto& held : locks) {
		if (!isAffected(held)) {
			continue;
		}
		if (held.range.first < range.first) {
			held.range.last = range.first - 1;
		} else {
			held.range.first = range.last + 1;
		}
	}

	return Ok();
}


void
LockTable::releaseFid(SessionId session, styxe::Fid fid) noexcept {
	auto const fidIt = _fidNodes.find(FidKey{session, fid});
	if (fidIt == _fidNodes.end()) {
		return;
	}

	for (auto const key : fidIt->second) {
		releaseThrough(key, session, fid);
	}
	_fidNodes.erase(fidIt);
}


size_t
LockTable::releaseThrough(uint64 node, SessionId session, styxe::Fid fid) noexcept {
	auto const nodeIt = _byNode.find(node);
	if (nodeIt == _byNode.end()) {
		return 0;
	}

	auto const removed = std::erase_if(nodeIt->second, [session, fid](Lock const& held) noexcept {
		return held.owner.session == session && held.fid == fid;
	});
	if (nodeIt->second.empty()) {
		_byNode.erase(nodeIt);
	}
	if (removed > 0) {
		_totalLocks -= removed;
		decrementSessionCount(session, removed);
		tellWaiters(node, {0, std::numeric_limits<uint64>::max()});
	}
	return removed;
}


//----------------------------------------------------------------------------------------------------------------------
// Waiting for locks
//----------------------------------------------------------------------------------------------------------------------

LockTable::Wait::Wait(LockTable& table, Lock wanted, Waiter& waiter)
	: _table{table}
	, _wanted{mv(wanted)}
	, _waiter{waiter} {
	auto const key = nodeKey(_wanted.nodeId);
	try {
		_table._waits[key].push_back(this);
	} catch (...) {
		if (auto const it = _table._waits.find(key); it != _table._waits.end() && it->second.empty()) {
			_table._waits.erase(it);
		}
		throw;
	}
}


LockTable::Wait::~Wait() {
	auto const it = _table._waits.find(nodeKey(_wanted.nodeId));
	if (it == _table._waits.end()) {
		return;
	}
	std::erase(it->second, this);
	if (it->second.empty()) {
		_table._waits.erase(it);
	}
}


bool
LockTable::hasRoomToWait(kasofs::INode::Id nodeId) const noexcept {
	auto const it = _waits.find(nodeKey(nodeId));
	return it == _waits.end() || it->second.size() < MaxWaits;
}


void
LockTable::tellWaiters(uint64 node, Range released) const noexcept {
	auto const it = _waits.find(node);
	if (it == _waits.end()) {
		return;
	}
	for (auto const* const wait : it->second) {
		if (overlaps(wait->wanted().range, released) && !findConflict(wait->wanted())) {
			wait->_waiter.onLockFree();
		}
	}
}


//----------------------------------------------------------------------------------------------------------------------
// Locks of clients that were cut off
//----------------------------------------------------------------------------------------------------------------------

void
LockTable::keep(SessionId session, styxe::Fid fid, kasofs::Vfs::Hold& hold, TimePoint now) noexcept {
	auto const fidIt = _fidNodes.find(FidKey{session, fid});
	if (fidIt == _fidNodes.end() || fidIt->second.size() != 1) {
		return;
	}
	auto const node = fidIt->second.front();
	auto const nodeIt = _byNode.find(node);
	if (nodeIt == _byNode.end()) {
		return;
	}

	size_t count = 0;
	for (auto const& held : nodeIt->second) {
		if (held.owner.session != session || held.fid != fid) {
			continue;
		}
		if (!held.owner.canReturn) {
			return;
		}
		count += 1;
	}
	if (count == 0 || count > MaxKept - _keptCount) {
		return;
	}

	auto const isWithoutMemory = runsOutOfMemory([&]() {
		_kept.push_back(Kept{session, fid, node, count, now + KeepTime, {}});
	});
	if (isWithoutMemory) {
		return;
	}
	_kept.back().hold = mv(hold);
	_keptCount += count;
	_fidNodes.erase(fidIt);  // So they are not released with the fid
}


std::optional<LockTable::TimePoint>
LockTable::nextExpiry() const noexcept {
	return _kept.empty() ? std::nullopt : std::optional{_kept.front().until};
}


void
LockTable::expire(TimePoint now) noexcept {
	if (!_taken.empty() && !isStarting(now)) {
		_taken.clear();
	}
	while (!_kept.empty() && _kept.front().until <= now) {
		auto const& oldest = _kept.front();
		releaseThrough(oldest.node, oldest.session, oldest.fid);  // Those that were not given back
		_keptCount -= oldest.count;
		_kept.pop_front();
	}
}


void
LockTable::releaseKept() noexcept { expire(TimePoint::max()); }


bool
LockTable::isHeld(Lock const& wanted) const noexcept {
	auto const nodeIt = _byNode.find(nodeKey(wanted.nodeId));
	if (nodeIt == _byNode.end()) {
		return false;
	}

	auto const& locks = nodeIt->second;
	for (auto at = wanted.range.first;;) {  // Locks of one owner do not overlap, but one can follow another
		auto const it = std::ranges::find_if(locks, [&](Lock const& held) noexcept {
			return held.range.first <= at && at <= held.range.last
					&& (held.isExclusive || !wanted.isExclusive)
					&& isSame(held.owner, wanted.owner);
		});
		if (it == locks.end()) {
			return false;
		}
		if (it->range.last >= wanted.range.last) {
			return true;
		}
		at = it->range.last + 1;
	}
}


apsio::Result<bool>
LockTable::reclaim(Lock wanted, size_t maxLocks, bool isRecent, TimePoint now) {
	if (!isHeld(wanted)) {
		// An earlier server can have had the lock. If the owner was there less than KeepTime ago, that server kept it
		// until it ended. So nobody else can have had it, except since this one has started
		if (!isRecent || _hasMissedSome || !isStarting(now)) {
			return Ok(false);
		}
		auto const takenIt = _taken.find(wanted.path);
		if (takenIt != _taken.end() && std::ranges::any_of(takenIt->second, [&](Lock const& taken) noexcept {
					return conflicts(taken, wanted); })) {
			return Ok(false);
		}
	}

	return acquire(mv(wanted), maxLocks);
}


void
LockTable::noteTaken(Lock const& taken, TimePoint now) noexcept {
	if (_hasMissedSome || !isStarting(now)) {
		return;
	}

	_hasMissedSome = runsOutOfMemory([&]() {
		auto& ofFile = _taken[taken.path];
		auto const isKnown = std::ranges::any_of(ofFile, [&](Lock const& other) noexcept {
			return isSame(other.owner, taken.owner) && other.isExclusive == taken.isExclusive
					&& other.range.first == taken.range.first && other.range.last == taken.range.last;
		});
		if (!isKnown) {
			ofFile.push_back(taken);
			_takenCount += 1;
		}
	});
	if (_hasMissedSome || _takenCount > MaxKept) {
		_hasMissedSome = true;
		_taken.clear();
	}
}


size_t
LockTable::countOf(SessionId session) const noexcept {
	auto const it = _sessionCounts.find(session);
	return (it != _sessionCounts.end()) ? it->second : 0;
}


void
LockTable::decrementSessionCount(SessionId session, size_t count) noexcept {
	auto const it = _sessionCounts.find(session);
	if (it != _sessionCounts.end()) {
		if (it->second <= count) {
			_sessionCounts.erase(it);
		} else {
			it->second -= count;
		}
	}
}
