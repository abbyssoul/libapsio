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
 *	@file		src/job.cpp
 ******************************************************************************/
#include "job.hpp"

#include <utility>  // std::exchange


using namespace apsio::impl;


Inbox::~Inbox() { destroyAll(); }


void
Inbox::push(Job& job) noexcept {
	job.nextDone = _last.load(std::memory_order_relaxed);
	while (!_last.compare_exchange_weak(job.nextDone, &job)) {}

	// Sequentially consistent with onPosted: either that finds the job, or this posts again
	if (!_isPosted.exchange(true)) {
		postWithin(_storage, _iocontext, [self = shared_from_this()]() { self->onPosted(); });
	}
}


Job*
Inbox::takeAll() noexcept {
	Job* first = nullptr;
	for (auto* job = _last.exchange(nullptr); job != nullptr;) {
		auto* const earlier = std::exchange(job->nextDone, first);
		first = job;
		job = earlier;
	}
	return first;
}


void
Inbox::onPosted() {
	_isPosted.store(false);
	if (_owner) {
		_owner->onTurn();
	} else {
		destroyAll();
	}
}


void
Inbox::destroyAll() noexcept {
	for (auto* job = takeAll(); job != nullptr;) {
		auto const done = std::unique_ptr<Job>{job};
		job = done->nextDone;
	}
}
