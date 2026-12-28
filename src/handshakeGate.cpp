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
/*******************************************************************************
 * libapsio: limits how many handshakes of TLS go on at the same time
 *	@file		src/handshakeGate.cpp
 ******************************************************************************/
#include "handshakeGate.hpp"

#include <algorithm>  // std::clamp, std::max


using namespace Solace;
using namespace apsio::impl;


HandshakePlace::~HandshakePlace() {
	if (_gate) {
		_gate->leave(*this);
	}
}


void
HandshakePlace::finish() noexcept {
	if (_gate) {
		constexpr auto Max = HandshakeGate::MaxTimeInCrowd;
		auto& time = _gate->_timeInCrowd;
		time = time < Max - HandshakeGate::TimeForFinished ? time + HandshakeGate::TimeForFinished : Max;
	}
}


HandshakeGate::HandshakeGate(BufferPool& buffers) noexcept
	: _buffers{buffers}
	, _maxPlaces{static_cast<size_t>(std::max<BufferPool::size_type>(buffers.capacity() / ShareOfMemory / MemoryOfOne, 1))}
	, _crowd{std::min(_maxPlaces, Crowd)}
	, _leastTime{std::clamp(std::chrono::milliseconds{std::min<size_t>(_maxPlaces, 1000)}, MinTime, MaxTimeInCrowd)}
{}


HandshakeGate::~HandshakeGate() {
	for (auto* const list : {&_taken, &_waiting}) {
		while (auto* const place = list->pop()) {  // The session can be there for longer than the server
			place->_gate = nullptr;
			place->_memory = {};
		}
	}
}


HandshakeGate::Answer
HandshakeGate::ask(HandshakePlace& place, ShardMember& member, NativeSocket socket, TimePoint now) noexcept {
	using State = HandshakePlace::State;

	if (place._state == State::New) {
		place._gate = this;
		place._member = &member;
		place._socket = socket;
		if (_waiting.empty() && canBegin()) {
			begin(place, now);
		} else {
			place._state = State::Waiting;
			_waiting.push(place);
			_waitingCount += 1;
		}
	}

	return place._state == State::Taken ? Answer::Go
			: place._state == State::Waiting ? Answer::Wait : Answer::TooLate;
}


bool
HandshakeGate::canBegin() noexcept {
	if (_takenCount >= _maxPlaces) {
		return false;
	}

	auto maybeMemory = _buffers.reserveForWork(MemoryOfOne);
	if (maybeMemory) {
		_nextMemory = maybeMemory.moveResult();
		return true;
	}
	return _takenCount == 0;  // One can always go on, or a server whose sessions have all the memory would let nobody in
}


void
HandshakeGate::begin(HandshakePlace& place, TimePoint now) noexcept {
	place._memory = mv(_nextMemory);
	_nextMemory = {};
	place._since = now;
	place._state = HandshakePlace::State::Taken;
	_taken.push(place);
	_takenCount += 1;
}


HandshakePlace*
HandshakeGate::findLate(TimePoint now) noexcept {
	// Those that have sent something wait for us. There can be many of them if this thread was busy
	auto* place = _taken.front();
	for (size_t i = 0; place && i < MaxInTurn; ++i, place = _taken.after(*place)) {
		auto const time = now - place->_since;
		if (time < (_waitingCount >= _crowd ? _timeInCrowd : MaxTime)) {
			return nullptr;
		}
		if (time >= MaxTimeOfAnybody || !hasArrived(place->_socket)) {
			return place;
		}
	}
	return nullptr;
}


void
HandshakeGate::lose(HandshakePlace& place) noexcept {
	_taken.remove(place);
	_takenCount -= 1;
	place._memory = {};
	place._gate = nullptr;
	place._state = HandshakePlace::State::Lost;
}


void
HandshakeGate::leave(HandshakePlace& place) noexcept {
	if (place.isWaiting()) {
		_waiting.remove(place);
		_waitingCount -= 1;
	} else {
		lose(place);
		_isPlaceFree = true;
	}
}


std::optional<HandshakeGate::TimePoint>
HandshakeGate::nextLook(TimePoint now) const noexcept {
	return _waitingCount == 0 ? std::nullopt : std::optional{now + PollInterval};
}
