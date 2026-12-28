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
#include "sendGate.hpp"

#include <solace/assert.hpp>
#include <solace/utils.hpp>

#include <bit>  // std::countr_zero, std::popcount


using namespace Solace;
using namespace apsio::impl;


size_t
SendGate::turnCount() const noexcept {
	return MaxTurns - static_cast<size_t>(std::popcount(_free));
}


bool
SendGate::enter(Sender& sender) noexcept {
	if (_waiting.empty()) {
		if (sender.turn != Sender::NoTurn) {  // Nobody wants the turn it had: go on with it
			auto& turn = _turns[static_cast<size_t>(sender.turn)];
			turn.since = Clock::now();
			turn.isWritten = false;
			return true;
		}
		if (_free == 0) {
			endFinished();
		}
		if (_free != 0) {
			begin(sender);
			return true;
		}
	} else {
		leave(sender);  // To the end of the line, or those who always have something to send would keep their turns
	}

	_waiting.push(sender);
	_waitingCount.add();
	_owner.wake();  // To find out when to look next

	return false;
}


void
SendGate::onWritten(Sender& sender) noexcept {
	if (sender.turn == Sender::NoTurn) {
		return;
	}

	if (sender.hasArrived()) {  // On a fast network there is no need for others to wait at all
		leave(sender);
	} else {
		_turns[static_cast<size_t>(sender.turn)].isWritten = true;
	}
}


void
SendGate::leave(Sender& sender) noexcept {
	if (isWaiting(sender)) {
		_waiting.remove(sender);
		_waitingCount.remove();
	}
	if (sender.turn == Sender::NoTurn) {
		return;
	}

	end(sender);
	if (!_waiting.empty()) {
		_owner.wake();
	}
}


void
SendGate::begin(Sender& sender) noexcept {
	auto const index = std::countr_zero(_free);
	_free &= _free - 1;
	_turns[static_cast<size_t>(index)] = {&sender, Clock::now(), false};
	sender.turn = index;
}


void
SendGate::end(Sender& sender) noexcept {
	_turns[static_cast<size_t>(sender.turn)] = {};
	_free |= uint64{1} << sender.turn;
	sender.turn = Sender::NoTurn;
}


void
SendGate::endFinished() noexcept {
	// To look takes a system call for each turn: with many clients, that would take longer than to send
	auto const now = Clock::now();
	if (now - _checkedAt < PollInterval / 2) {
		return;
	}

	_checkedAt = now;
	for (auto active = ~_free; active != 0; active &= active - 1) {
		auto const& turn = _turns[static_cast<size_t>(std::countr_zero(active))];
		if (now - turn.since >= MaxTurnTime || (turn.isWritten && turn.sender->hasArrived())) {
			end(*turn.sender);
		}
	}
}


void
SendGate::deliver() noexcept {
	if (_waiting.empty()) {
		return;
	}

	if (_free == 0) {
		endFinished();
	}
	// Whoever has sent all at once can be back in line already. So this has an end
	for (size_t i = 0; i < MaxTurns && !_waiting.empty() && _free != 0; ++i) {
		auto& sender = *_waiting.pop();
		_waitingCount.remove();
		begin(sender);
		sender.onSendTurn();
	}

	if (!_waiting.empty() && _free != 0) {
		_owner.wake();
	}
}


std::optional<SendGate::Clock::time_point>
SendGate::nextLook() const noexcept {
	return _waiting.empty() ? std::nullopt : std::optional{Clock::now() + PollInterval};
}
