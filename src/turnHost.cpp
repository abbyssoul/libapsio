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
 *	@file		src/turnHost.cpp
 ******************************************************************************/
#include "turnHost.hpp"


using namespace apsio::impl;


TurnHost::TurnHost(asio::io_context& iocontext)
	: _state{std::make_shared<State>(iocontext)}
{
	_state->self = _state;
}


TurnHost::~TurnHost() {
	_state->runner = nullptr;
	forgetTime();
}


void
TurnHost::wake() noexcept {
	if (_state->isPosted) {
		return;
	}

	_state->isPosted = true;
	postWithin(_state->postStorage, _state->iocontext, [state = _state]() {
		state->isPosted = false;
		if (state->runner) {
			state->runner->onTurn();
		}
	});
}


void
TurnHost::wakeAt(TimePoint time) noexcept {
	auto& state = *_state;
	if (state.wantedAt && *state.wantedAt <= time) {
		return;
	}

	state.wantedAt = time;
	if (state.isTimerSet) {
		state.timer.cancel();  // Its handler sets the timer again: until it has run, there is no memory for another one
	} else {
		state.startTimer();
		if (!state.isTimerSet) {  // Not even for a timer: do not wait
			state.wantedAt.reset();
			wake();
		}
	}
}


void
TurnHost::forgetTime() noexcept {
	_state->wantedAt.reset();
	if (_state->isTimerSet) {
		_state->timer.cancel();
	}
}


void
TurnHost::State::startTimer() noexcept {
	isTimerSet = !runsOutOfMemory([this]() {
		timer.expires_at(*wantedAt);
		timer.async_wait(within(timerStorage, [state = self.lock()](asio::error_code const& ec) {
			state->isTimerSet = false;
			if (!state->runner || !state->wantedAt) {
				return;
			}
			if (ec) {
				state->startTimer();
				if (state->isTimerSet) {
					return;
				}
			}

			state->wantedAt.reset();
			state->runner->onTurn();
		}));
	});
}
