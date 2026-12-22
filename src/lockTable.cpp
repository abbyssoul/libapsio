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

bool
isSameOwner(LockTable::Owner const& lhs, LockTable::Owner const& rhs) noexcept {
	return lhs.session == rhs.session && lhs.processId == rhs.processId && lhs.clientId == rhs.clientId;
}

bool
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
	auto const it = std::find_if(_locks.begin(), _locks.end(), [&wanted](Lock const& held) {
		return held.nodeId == wanted.nodeId
				&& (held.isExclusive || wanted.isExclusive)
				&& overlaps(held.range, wanted.range)
				&& !isSameOwner(held.owner, wanted.owner);
	});

	return (it == _locks.end()) ? nullptr : &*it;
}


apsio::Result<bool>
LockTable::acquire(Lock wanted, size_t maxLocks) {
	if (findConflict(wanted)) {
		return Ok(false);
	}

	if (countOf(wanted.owner.session) >= maxLocks) {
		return makeError(SystemErrors::NoLock, "lock: too many locks");
	}

	_locks.reserve(_locks.size() + 2);  // The new lock and one that is split: allocate before anything changes
	auto released = release(wanted.nodeId, wanted.range, wanted.owner, maxLocks);
	if (!released) {
		return released.moveError();
	}

	_locks.emplace_back(mv(wanted));
	return Ok(true);
}


apsio::Result<void>
LockTable::release(kasofs::INode::Id nodeId, Range range, Owner const& owner, size_t maxLocks) {
	auto const isAffected = [&](Lock const& held) {
		return held.nodeId == nodeId && overlaps(held.range, range) && isSameOwner(held.owner, owner);
	};

	// Locks of one owner do not overlap: at most one of them extends past both ends of the range.
	auto const split = std::find_if(_locks.begin(), _locks.end(), [&](Lock const& held) {
		return isAffected(held) && held.range.first < range.first && held.range.last > range.last;
	});
	if (split != _locks.end()) {
		if (countOf(owner.session) >= maxLocks) {
			return makeError(SystemErrors::NoLock, "lock: too many locks");
		}

		auto rest = *split;
		rest.range.first = range.last + 1;
		split->range.last = range.first - 1;
		_locks.emplace_back(mv(rest));
		return Ok();
	}

	_locks.erase(std::remove_if(_locks.begin(), _locks.end(), [&](Lock const& held) {
		return isAffected(held) && held.range.first >= range.first && held.range.last <= range.last;
	}), _locks.end());

	for (auto& held : _locks) {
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
	_locks.erase(std::remove_if(_locks.begin(), _locks.end(), [session, fid](Lock const& held) {
		return held.owner.session == session && held.fid == fid;
	}), _locks.end());
}


size_t
LockTable::countOf(SessionId session) const noexcept {
	return std::count_if(_locks.begin(), _locks.end(),
						 [session](Lock const& held) { return held.owner.session == session; });
}
