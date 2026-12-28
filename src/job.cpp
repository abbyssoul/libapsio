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

#include "session.hpp"
#include "shard.hpp"


using namespace Solace;
using namespace apsio::impl;


void
Job::run() noexcept {
	if (isReturning) {
		shard->onJobDone(std::unique_ptr<Job>{this});
		return;
	}

	if (kind == Kind::Send) {
		sendError = sender->sendFromThread(*this);
	} else {
		if (timing.isMeasured) {
			timing.begun = RequestTiming::Clock::now();
		}
		outcome = mv(*work).run(isAbandoned);
		if (timing.isMeasured) {
			timing.done = RequestTiming::Clock::now();
		}
	}

	isReturning = true;
	shard->post(*this);  // From now on it can be gone
}
