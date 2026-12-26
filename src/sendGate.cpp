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


SendGate::SendGate(asio::io_context& iocontext)
	: _iocontext{iocontext}
	, _timer{iocontext}
	, _storage{std::make_shared<Storage>()}
{}


SendGate::~SendGate() {
	while (_firstWaiting) {  // One by one: if each destroyed the next, a long queue would exhaust the stack
		removeFirst();
	}
}


size_t
SendGate::turnCount() const noexcept {
	return MaxTurns - static_cast<size_t>(std::popcount(_free));
}


bool
SendGate::enter(std::shared_ptr<Sender> sender) noexcept {
	if (!_firstWaiting) {
		if (sender->_turn != Sender::NoTurn) {  // Nobody wants the turn it had: go on with it
			auto& turn = _turns[static_cast<size_t>(sender->_turn)];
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
		leave(*sender);  // To the end of the line, or those who always have something to send would keep their turns
	}

	sender->_isWaiting = true;
	auto* const last = sender.get();
	(_lastWaiting ? _lastWaiting->_nextWaiting : _firstWaiting) = mv(sender);
	_lastWaiting = last;
	deliverLater();

	return false;
}


void
SendGate::onWritten(Sender& sender) noexcept {
	if (sender._turn == Sender::NoTurn) {
		return;
	}

	if (sender.hasArrived()) {  // On a fast network there is no need for others to wait at all
		leave(sender);
	} else {
		_turns[static_cast<size_t>(sender._turn)].isWritten = true;
	}
}


void
SendGate::leave(Sender& sender) noexcept {
	if (sender._turn == Sender::NoTurn) {
		return;
	}

	end(sender);
	if (_firstWaiting) {
		postDelivery();
	}
}


void
SendGate::begin(std::shared_ptr<Sender> const& sender) noexcept {
	auto const index = std::countr_zero(_free);
	_free &= _free - 1;
	_turns[static_cast<size_t>(index)] = {sender, Clock::now(), false};
	sender->_turn = index;
}


void
SendGate::end(Sender& sender) noexcept {
	_turns[static_cast<size_t>(sender._turn)] = {};
	_free |= uint64{1} << sender._turn;
	sender._turn = Sender::NoTurn;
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
		auto const i = static_cast<size_t>(std::countr_zero(active));
		auto const bit = uint64{1} << i;

		auto const& turn = _turns[i];
		auto const sender = turn.sender.lock();
		if (!sender) {  // It was destroyed without a chance to leave
			_turns[i] = {};
			_free |= bit;
		} else if (now - turn.since >= MaxTurnTime || (turn.isWritten && sender->hasArrived())) {
			end(*sender);
		}
	}
}


std::shared_ptr<SendGate::Sender>
SendGate::removeFirst() noexcept {
	auto first = mv(_firstWaiting);
	_firstWaiting = mv(first->_nextWaiting);
	if (!_firstWaiting) {
		_lastWaiting = nullptr;
	}
	first->_isWaiting = false;

	return first;
}


void
SendGate::deliver() {
	if (_free == 0) {
		endFinished();
	}
	// Whoever has sent all at once can be back in line already. So this has an end
	for (size_t i = 0; i < MaxTurns && _firstWaiting && _free != 0; ++i) {
		auto const sender = removeFirst();
		begin(sender);
		sender->onSendTurn();
	}

	if (_firstWaiting) {
		if (_free != 0) {
			postDelivery();
		} else {
			deliverLater();
		}
	}
}


void
SendGate::postDelivery() noexcept {
	if (_isDeliveryPosted) {
		return;
	}

	_isDeliveryPosted = true;
	postWithin(_storage->delivery, _iocontext, [storage = _storage, weakGate = weak_from_this()]() {
		if (auto const gate = weakGate.lock()) {
			gate->_isDeliveryPosted = false;
			gate->deliver();
		}
	});
}


void
SendGate::deliverLater() noexcept {
	if (_isTimerSet) {
		return;
	}

	_isTimerSet = true;
	auto const isWithoutMemory = runsOutOfMemory([this]() {
		_timer.expires_after(PollInterval);
		_timer.async_wait(within(_storage->timer, [storage = _storage, weakGate = weak_from_this()]
												  (asio::error_code const&) {
			if (auto const gate = weakGate.lock()) {
				gate->_isTimerSet = false;
				gate->deliver();
			}
		}));
	});
	if (isWithoutMemory) {  // Not even for a timer: do not wait
		_isTimerSet = false;
		postDelivery();
	}
}
