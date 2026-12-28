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
 * Signals that ask a program to do something
 *	@file		examples/signals.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_EXAMPLES_SIGNALS_HPP
#define APSIO_EXAMPLES_SIGNALS_HPP

#include <csignal>
#include <initializer_list>

#include <pthread.h>  // pthread_sigmask


/**
 * Signals that one thread waits for. All others have to ignore them, so this comes before any thread is started: they
 * inherit that.
 */
class Signals final {
public:
	Signals(std::initializer_list<int> numbers) noexcept {
		sigemptyset(&_signals);
		for (auto const number : numbers) {
			sigaddset(&_signals, number);
		}
		pthread_sigmask(SIG_BLOCK, &_signals, nullptr);
	}

	/// @return Number of the next one.
	int
	wait() const noexcept {
		int number = 0;
		sigwait(&_signals, &number);
		return number;
	}

private:
	sigset_t _signals{};
};

#endif  // APSIO_EXAMPLES_SIGNALS_HPP
