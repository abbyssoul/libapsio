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
 *	@file		src/shard.cpp
 ******************************************************************************/
#include "shard.hpp"

#include "session.hpp"

#include <asio/post.hpp>

#include <algorithm>  // std::min
#include <exception>
#include <utility>  // std::exchange


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


Shard::Shard(asio::io_context& iocontext, TurnHost& host, BufferPool& buffers, SendGate& gate, Workers const& workers,
			 std::shared_ptr<Levels> levels, std::shared_ptr<ChangeHub> const& changes)
	: _iocontext{iocontext}
	, _host{host}
	, _buffers{buffers}
	, _gate{gate}
	, _workers{workers}
	, _levels{mv(levels)}
	, _changes{changes}
	, _inbox{std::make_shared<Inbox>(iocontext)}
	, _clock{Clock::Source::now()}
	, _handshakes{buffers}
	, _now{Clock::Source::now()}
{
	_inbox->setOwner(this);
	_host.setRunner(this);
}


Shard::~Shard() {
	_host.setRunner(nullptr);
	_inbox->setOwner(nullptr);
	for (auto const& chunk : _chunks) {
		for (auto& slot : *chunk) {
			if (auto const member = mv(slot.member)) {
				member->abandon();
			}
		}
	}
}


apsio::Result<void>
Shard::open() noexcept {
	if (_reactor) {
		return Ok();
	}

	auto maybeReactor = Reactor::make(_iocontext, *this);
	if (!maybeReactor) {
		return maybeReactor.moveError();
	}
	_reactor = maybeReactor.moveResult();
	return Ok();
}


bool
Shard::hasThreadsToSend() const noexcept {
#if defined(__linux__)
	return static_cast<bool>(_workers.sends);
#else
	return false;
#endif
}


void
Shard::add(std::shared_ptr<ShardMember> const& member) {
	if (_firstFree == NoSlot) {
		auto const begin = static_cast<uint32>(_chunks.size() * ChunkSize);
		auto& chunk = *_chunks.emplace_back(std::make_unique<Chunk>());
		for (uint32 i = ChunkSize; i > 0; --i) {
			chunk[i - 1].nextFree = std::exchange(_firstFree, begin + i - 1);
		}
	}

	auto const index = _firstFree;
	auto& slot = slotAt(index);
	_firstFree = slot.nextFree;
	slot.member = member;
	member->handle = {Handle::Kind::Member, slot.generation, index};
	_memberCount += 1;
	_host.wake();  // To begin to wait for it
}


void
Shard::remove(ShardMember& member) noexcept {
	_clock.drop(member);
	_ready.remove(member);

	auto& slot = slotAt(member.handle.slot);
	auto const released = mv(slot.member);
	slot.generation = (slot.generation + 1) & Handle::GenerationMask;
	slot.nextFree = std::exchange(_firstFree, member.handle.slot);
	_memberCount -= 1;
	if (_memberCount == 0) {  // Then there is nothing to wait for
		_host.wake();
	}
}


ShardMember*
Shard::find(Handle handle) noexcept {
	if (handle.slot >= _chunks.size() * ChunkSize) {
		return nullptr;
	}

	auto const& slot = slotAt(handle.slot);
	return slot.generation == handle.generation ? slot.member.get() : nullptr;
}


void
Shard::markReady(ShardMember& member) noexcept {
	if (!_ready.contains(member)) {
		_ready.push(member);
		if (!_isInTurn) {
			_host.wake();
		}
	}
}


//----------------------------------------------------------------------------------------------------------------------
// Turns
//----------------------------------------------------------------------------------------------------------------------

void
Shard::onTurn() {
	if (_isInTurn || !_reactor) {
		return;
	}

	struct Turn {
		explicit Turn(bool& flag) noexcept
			: isInTurn{flag} { isInTurn = true; }
		~Turn() { isInTurn = false; }

		bool& isInTurn;
	};

	{
		auto const turn = Turn{_isInTurn};
		for (size_t i = 0; i == 0 || (i < MaxRounds && !_ready.empty()); ++i) {
			round();
		}
	}
	settle();
}


void
Shard::round() {
	_now = Clock::Source::now();
	_handshakeCount = 0;
	takeFinishedJobs();
	for (auto const& event : _reactor->poll()) {
		onEvent(event);
	}
	_buffers.deliver();
	_gate.deliver();
	_handshakes.deliver(_now, [this](ShardMember& member) noexcept { markReady(member); });
	advanceReady();
	_clock.expire(_now, [this](Clock::Entry& entry) {
		auto& member = static_cast<ShardMember&>(entry);
		guarded(member, [&]() { member.onClock(_now); });
	});
}


void
Shard::onEvent(Event const& event) {
	auto* const member = find(event.handle);
	if (!member) {
		return;
	}
	if (event.handle.kind == Handle::Kind::Gateway) {
		guarded(*member, [&]() { member->onGatewayEvent(event); });
		return;
	}
	if (member->isInHandshake()) {
		if (_handshakeCount >= MaxHandshakes) {	 // It is reported again
			return;
		}
		_handshakeCount += 1;
	}

	_ready.remove(*member);
	guarded(*member, [&]() { member->advance(event); });
}


void
Shard::advanceReady() {
	// Those that become ready meanwhile have their turn in the next round
	auto ready = IntrusiveList<ShardMember, ReadyMembers>{};
	ready.take(_ready);
	while (auto* const member = ready.pop()) {
		guarded(*member, [&]() { member->advance({}); });
	}
}


void
Shard::settle() noexcept {
	if (_jobCount == 0) {
		_workGuard.reset();
	}
	if (_memberCount == 0) {
		_reactor->disarm();
		_host.forgetTime();
		return;
	}

	if (!_ready.empty() || _buffers.isRoomWanted() || _handshakes.isPlaceFree() || !_reactor->arm()) {
		_host.wake();
	}
	auto next = _clock.next();
	if (auto const look = _gate.nextLook()) {
		next = next ? std::min(*next, *look) : *look;
	}
	if (auto const look = _handshakes.nextLook(_now)) {
		next = next ? std::min(*next, *look) : *look;
	}
	if (next) {
		_host.wakeAt(*next);
	}
}


//----------------------------------------------------------------------------------------------------------------------
// Other threads
//----------------------------------------------------------------------------------------------------------------------

bool
Shard::run(asio::any_io_executor const& threads, std::unique_ptr<Job>&& job, LevelCounter& level) noexcept {
	try {
		if (!_workGuard) {
			_workGuard.emplace(_iocontext.get_executor());
		}
		asio::post(threads, [inbox = _inbox, job = mv(job)]() mutable {
			if (job->task == Job::Task::Send) {
				job->sendError = job->sender->sendFromThread(*job);
			} else {
				auto const isMeasured = job->timing.isMeasured;
				if (isMeasured) {
					job->timing.begun = RequestTiming::Clock::now();
				}
				job->outcome = mv(*job->work).run(job->isAbandoned);
				if (isMeasured) {
					job->timing.done = RequestTiming::Clock::now();
				}
			}
			inbox->push(*job.release());
		});
	} catch (std::exception const&) {
		return false;
	}

	level.add();
	_jobCount += 1;
	return true;
}


bool
Shard::runFileWork(std::unique_ptr<Job>&& job) noexcept {
	job->task = Job::Task::File;
	if (job->timing.isMeasured) {
		job->timing.usedThread = true;
		job->timing.handedOver = RequestTiming::Clock::now();
	}
	return run(_workers.files, mv(job), _levels->fileWork);
}


bool
Shard::runSend(std::unique_ptr<Job>&& job) noexcept {
	job->task = Job::Task::Send;
	return run(_workers.sends, mv(job), _levels->sendWork);
}


#if defined(APSIO_WITH_TLS)

std::unique_ptr<TlsSealer>
Shard::takeSealer() noexcept {
	if (!_sealers.empty()) {
		auto sealer = mv(_sealers[_sealers.size() - 1]);
		_sealers.pop_back();
		return sealer;
	}

	auto maybeSealer = TlsSealer::make(_buffers);
	return maybeSealer ? maybeSealer.moveResult() : nullptr;
}


void
Shard::giveBack(std::unique_ptr<TlsSealer>&& sealer) noexcept {
	auto idle = mv(sealer);
	if (idle && !_sealers.full()) {
		idle->left = {};
		[[maybe_unused]] auto const added = _sealers.push_back(mv(idle));
	}
}

#endif  // APSIO_WITH_TLS


void
Shard::takeFinishedJobs() {
	for (auto* job = _inbox->takeAll(); job != nullptr;) {
		auto done = std::unique_ptr<Job>{job};
		job = std::exchange(done->nextDone, nullptr);
		_jobCount -= 1;
		onJobDone(mv(done));
	}
}


void
Shard::onJobDone(std::unique_ptr<Job>&& job) {
	if (job->task == Job::Task::Send) {
		_levels->sendWork.remove();
		auto const sender = mv(job->sender);
		guarded(*sender, [&]() { sender->onThreadSent(mv(job)); });
		return;
	}

	_levels->fileWork.remove();
	// Tell watchers before confirming a write. Even a failed write can have changed the file
	if (auto const& written = job->work->written) {
		auto const isWithoutMemory = runsOutOfMemory([&]() {
			if (auto* const session = job->session) {
				auto const own = ChangeFeed::OwnChanges{session->changeFeed()};
				session->server().vfs().changed(*written, kasofs::ChangeKind::Content);
			} else if (auto const changes = _changes.lock()) {
				changes->writtenByEnded(*written);
			}
		});
		if (isWithoutMemory && job->session) {
			job->session->endWithoutMemory();
		}
	}

	if (auto* const session = job->session) {
		session->onJobDone(*job.release());
	} else {
		finishEnded(*job);
	}
}


void
Shard::finishEnded(Job& job) noexcept {
	auto const changes = _changes.lock();
	if (job.work && job.work->names && changes && changes->hasSessions()) {	 // Otherwise nobody has to know
		runsOutOfMemory([&]() { job.work->names->finishEnded(); });
	}
}
