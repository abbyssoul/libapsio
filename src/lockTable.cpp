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
		return (held.isExclusive || wanted.isExclusive)
				&& overlaps(held.range, wanted.range)
				&& held.owner != wanted.owner;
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

	auto released = releaseIn(nodeLocks, wanted.range, wanted.owner, maxLocks, false);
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

	return Ok(true);
}


apsio::Result<void>
LockTable::release(kasofs::INode::Id nodeId, Range range, Owner const& owner, size_t maxLocks) {
	auto const nodeIt = _byNode.find(nodeKey(nodeId));
	if (nodeIt == _byNode.end()) {
		return Ok();
	}

	auto result = releaseIn(nodeIt->second, range, owner, maxLocks, true);
	if (result && nodeIt->second.empty()) {
		_byNode.erase(nodeIt);
	}

	return result;
}


apsio::Result<void>
LockTable::releaseIn(std::vector<Lock>& locks, Range range, Owner const& owner, size_t maxLocks, bool eraseEmpty) {
	auto const isAffected = [&](Lock const& held) noexcept {
		return overlaps(held.range, range) && held.owner == owner;
	};

	// Locks of one owner do not overlap: at most one of them extends past both ends of the range.
	auto const split = std::ranges::find_if(locks, [&](Lock const& held) noexcept {
		return isAffected(held) && held.range.first < range.first && held.range.last > range.last;
	});
	if (split != locks.end()) {
		if (countOf(owner.session) >= maxLocks) {
			return makeError(SystemErrors::NoLock, "lock: too many locks");
		}

		auto rest = *split;
		rest.range.first = range.last + 1;
		split->range.last = range.first - 1;
		locks.emplace_back(mv(rest));
		_sessionCounts[owner.session] += 1;
		_totalLocks += 1;
		return Ok();
	}

	auto const removed = std::erase_if(locks, [&](Lock const& held) noexcept {
		return isAffected(held) && held.range.first >= range.first && held.range.last <= range.last;
	});
	if (removed > 0) {
		_totalLocks -= removed;
		if (eraseEmpty) {
			decrementSessionCount(owner.session, removed);
		} else {
			_sessionCounts[owner.session] -= removed;
		}
	}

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

	size_t removedTotal = 0;
	for (auto const key : fidIt->second) {
		auto const nodeIt = _byNode.find(key);
		if (nodeIt == _byNode.end()) {
			continue;
		}

		auto const removed = std::erase_if(nodeIt->second, [session, fid](Lock const& held) noexcept {
			return held.owner.session == session && held.fid == fid;
		});
		removedTotal += removed;
		if (nodeIt->second.empty()) {
			_byNode.erase(nodeIt);
		}
	}

	_fidNodes.erase(fidIt);
	if (removedTotal > 0) {
		_totalLocks -= removedTotal;
		decrementSessionCount(session, removedTotal);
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
