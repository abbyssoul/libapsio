/*
 *  Copyright (C) 2026 Ivan Ryabov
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
#include "creationLog.hpp"
#include "outOfMemory.hpp"

#include <solace/posixErrorDomain.hpp>
#include <solace/utils.hpp>	 // mv


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace /*anonymous*/ {

/// What the containers take for a connection besides the connection itself, about.
constexpr size_t ConnectionOverhead = 8 * sizeof(void*);

}  // anonymous namespace


std::optional<CreationLog::Name>
CreationLog::parseName(StringView digits) noexcept {
	if (digits.size() != NameSize) {
		return std::nullopt;
	}

	uint64 parts[2] = {0, 0};
	for (StringView::size_type i = 0; i < NameSize; ++i) {
		auto const digit = digits[i];
		auto	   value = 0;
		if (digit >= '0' && digit <= '9') {
			value = digit - '0';
		} else if (digit >= 'a' && digit <= 'f') {
			value = digit - 'a' + 10;
		} else {
			return std::nullopt;
		}
		auto& part = parts[i / (NameSize / 2)];
		part	   = (part << 4) | static_cast<uint64>(value);
	}
	return Name{parts[0], parts[1]};
}


apsio::Result<void>
CreationLog::open(Name name, kasofs::User user, Session& session, BufferPool& memory) {
	if (_connections.contains(name)) {
		return makeError(GenericError::EXIST, "name of the connection");
	}

	auto maybeMemory = memory.reserveForWork(sizeof(Connection) + ConnectionOverhead);
	if (!maybeMemory) {
		return maybeMemory.moveError();
	}

	_connections.try_emplace(name, Connection{.user = user, .memory = maybeMemory.moveResult(), .session = &session});
	return Ok();
}


bool
CreationLog::isOver(Name name, kasofs::User user) const noexcept {
	auto const found = _connections.find(name);
	if (found == _connections.end() || !(found->second.user == user)) {
		return true;
	}
	if (!found->second.isClosed) {
		found->second.session->onReplaced();
		return false;
	}
	return found->second.workCount == 0;
}


void
CreationLog::beginWork(Name name) noexcept {
	if (auto const found = _connections.find(name); found != _connections.end()) {
		found->second.workCount += 1;
	}
}


void
CreationLog::endWork(Name name) noexcept {
	if (auto const found = _connections.find(name); found != _connections.end() && found->second.workCount > 0) {
		found->second.workCount -= 1;
	}
}


void
CreationLog::note(Request request, kasofs::INode::Id made, kasofs::Vfs& vfs, BufferPool& memory) noexcept {
	auto const found = request.connection ? _connections.find(*request.connection) : _connections.end();
	if (found == _connections.end()) {
		return;
	}

	auto& connection = found->second;
	if (connection.noted.size() == MaxNoted) {
		connection.noted[connection.oldest] = Noted{request.number, made};
		connection.oldest					= (connection.oldest + 1) % MaxNoted;
	} else {
		auto const isWithoutMemory = runsOutOfMemory([&]() {
			if (connection.noted.capacity() == 0) {
				auto maybeMemory = memory.reserveForWork(MaxNoted * sizeof(Noted));
				if (!maybeMemory) {
					return;
				}
				connection.noted.reserve(MaxNoted);
				connection.notedMemory = maybeMemory.moveResult();
			}
			connection.noted.push_back(Noted{request.number, made});
		});
		if (isWithoutMemory) {
			return;
		}
	}

	// It was made for a connection that ended meanwhile. No fid is going to hold it
	if (connection.isClosed && _heldCount < MaxHeld) {
		runsOutOfMemory([&]() {
			connection.holds.push_back(vfs.hold(made));
			_heldCount += 1;
		});
	}
}


void
CreationLog::close(Name name, bool hasAsked, kasofs::Vfs& vfs, TimePoint now) noexcept {
	auto const found = _connections.find(name);
	if (found == _connections.end()) {
		return;
	}

	auto&	   connection  = found->second;
	auto const count	   = connection.noted.size();
	auto	   isForgotten = (!hasAsked && connection.workCount == 0)
					   || _closed.size() >= MaxHeld || count > MaxHeld - _heldCount;
	if (!isForgotten) {
		isForgotten = runsOutOfMemory([&]() {
			connection.holds.reserve(count);
			_closed.push_back(Closed{name, now + KeepTime});
		});
	}
	if (isForgotten) {
		_connections.erase(found);
		return;
	}

	for (auto const& each : connection.noted) {
		connection.holds.push_back(vfs.hold(each.made));
	}
	_heldCount += count;
	connection.isClosed = true;
	connection.session = nullptr;
}


std::optional<kasofs::INode::Id>
CreationLog::find(Request request, kasofs::User user) const noexcept {
	auto const found = request.connection ? _connections.find(*request.connection) : _connections.end();
	if (found == _connections.end() || !(found->second.user == user)) {
		return std::nullopt;
	}

	for (auto const& each : found->second.noted) {
		if (each.number == request.number) {
			return each.made;
		}
	}
	return std::nullopt;
}


void
CreationLog::expire(TimePoint now) noexcept {
	while (!_closed.empty() && _closed.front().until <= now) {
		if (auto const found = _connections.find(_closed.front().name); found != _connections.end()) {
			_heldCount -= found->second.holds.size();
			_connections.erase(found);
		}
		_closed.pop_front();
	}
}


std::optional<CreationLog::TimePoint>
CreationLog::nextExpiry() const noexcept {
	return _closed.empty() ? std::nullopt : std::optional{_closed.front().until};
}
