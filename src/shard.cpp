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

#include "listener.hpp"
#include "log.hpp"
#include "session.hpp"
#include "sessionBase.hpp"

#include <algorithm>  // std::min
#include <exception>
#include <thread>  // std::this_thread
#include <utility>  // std::exchange


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


Shard::Shard(std::unique_ptr<Reactor>&& reactor, kasofs::Vfs& vfs, MemoryManager& memManager, Workers workers,
			 LogSink* log, MetricsSink* metrics)
	: _reactor{mv(reactor)}
	, _vfs{vfs}
	, _memManager{memManager}
	, _workers{workers}
	, _log{log}
	, _metrics{metrics}
	, _buffers{std::make_shared<BufferPool>(*this, memManager)}
	, _locks{Clock::Source::now()}
	, _changes{*this, vfs}
	, _waits{*this, vfs}
	, _gate{*this}
	, _clock{Clock::Source::now()}
	, _handshakes{*_buffers}
	, _probes{Clock::Source::now()}
	, _now{Clock::Source::now()}
{}


apsio::Result<std::unique_ptr<Shard>>
Shard::make(kasofs::Vfs& vfs, MemoryManager& memManager, Workers workers, LogSink* log, MetricsSink* metrics) {
	auto maybeReactor = Reactor::make();
	if (!maybeReactor) {
		return maybeReactor.moveError();
	}

	auto shard = std::unique_ptr<Shard>{};
	auto const isWithoutMemory = runsOutOfMemory([&]() {
		shard = std::make_unique<Shard>(maybeReactor.moveResult(), vfs, memManager, workers, log, metrics);
	});
	if (isWithoutMemory) {
		return makeError(GenericError::NOMEM, "server");
	}
	return apsio::Result<std::unique_ptr<Shard>>{types::okTag, mv(shard)};
}


Shard::~Shard() { end(); }


void
Shard::end() noexcept {
	if (_hasEnded) {
		return;
	}
	_hasEnded = true;

	for (auto const& listener : _listeners) {
		listener->close();
	}
	_listeners.clear();
	while (auto* const session = _sessions.back()) {
		session->terminate();
	}
	while (_jobCount > 0) {
		sleep(NoLimit);
		runTasks();
	}
	_locks.releaseKept();
	_creations.releaseClosed();
	while (_callerCount.load() > 0) {  // Such as the thread that has just returned the last job
		std::this_thread::yield();
	}
}


apsio::Result<void>
Shard::listen(DialString endpoint, Server::Config&& config) {
	using Limits = Server::BaseConfig;
	if (config.maxMessageSize < Limits::MinMessageSize || config.maxMessageSize > Limits::MaxMessageSize) {
		return makeError(GenericError::INVAL, "listen: maxMessageSize");
	}
	if (config.maxRequests == 0) {
		return makeError(GenericError::INVAL, "listen: maxRequests");
	}
	if (_hasEnded) {
		return makeError(GenericError::INVAL, "listen: the server has ended");
	}

	auto maybeListener = createListener(*this, endpoint, mv(config));
	if (!maybeListener) {
		return maybeListener.moveError();
	}

	_listeners.push_back(*maybeListener);
	auto started = (*maybeListener)->listen(endpoint);
	if (!started) {
		_listeners.pop_back();
	}
	return started;
}


apsio::Result<void>
Shard::reloadCredentials() {
	auto result = apsio::Result<void>{Ok()};
	for (auto const& listener : _listeners) {
		auto reloaded = apsio::Result<void>{Ok()};
		if (runsOutOfMemory([&]() { reloaded = listener->reloadCredentials(); })) {
			reloaded = makeError(GenericError::NOMEM, "credentials");
		}
		if (!reloaded && result) {
			result = mv(reloaded);
		}
	}
	return result;
}


size_t
Shard::shedClients(size_t count) noexcept {
	size_t ended = 0;
	for (auto* session = _sessions.back(); session != nullptr && ended < count; session = _sessions.back()) {
		session->shed();
		ended += 1;
	}
	return ended;
}


ServerStats
Shard::takeStats() noexcept {
	return {
		.sessions	   = _levels.sessions,
		.fileWork	   = _levels.fileWork.take(),
		.sendWork	   = _levels.sendWork.take(),
		.parked		   = _levels.parked.take(),
		.waitForMemory = _buffers->takeWaiting(),
		.waitForTurn   = _gate.takeWaiting(),
		.memoryUsed	   = _memManager.size() - _buffers->idleSize() + _buffers->reservedSize(),
		.memoryLimit   = _memManager.capacity(),
	};
}


void
Shard::onSessionMade(SessionBase& session) noexcept {
	_sessions.push(session);
	_levels.sessions += 1;
}


void
Shard::onSessionEnded(SessionBase& session) noexcept {
	_sessions.remove(session);
	_levels.sessions -= 1;
	if (!_hasEnded) {  // Then all do
		runsOutOfMemory([this]() { Log{_log}.info("Client disconnected. Clients now: {}", _levels.sessions); });
	}
}


bool
Shard::hasThreadsToSend() const noexcept {
#if defined(__linux__)
	return _workers.sends != nullptr;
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
}


void
Shard::remove(ShardMember& member) noexcept {
	_clock.drop(member);
	_ready.remove(member);

	auto& slot = slotAt(member.handle.slot);
	auto const released = mv(slot.member);
	slot.generation = (slot.generation + 1) & Handle::GenerationMask;
	slot.nextFree = std::exchange(_firstFree, member.handle.slot);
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
	}
}


//----------------------------------------------------------------------------------------------------------------------
// Turns
//----------------------------------------------------------------------------------------------------------------------

bool
Shard::turn(std::chrono::milliseconds limit) {
	if (_hasEnded) {
		return false;
	}

	auto const events = sleep(limit);
	_now = Clock::Source::now();
	_handshakeCount = 0;
	runTasks();
	if (_isStopping) {
		end();
		return false;
	}

	for (auto const& event : events) {
		onEvent(event);
	}
	_isWoken = false;
	_buffers->deliver();
	_gate.deliver();
	_handshakes.deliver(_now, [this](ShardMember& member) noexcept { markReady(member); });
	advanceReady();
	_clock.expire(_now, [this](Clock::Entry& entry) {
		auto& member = static_cast<ShardMember&>(entry);
		guarded(member, [&]() { member.onClock(_now); });
	});
	_locks.expire(_now);
	_creations.expire(_now);
	askSilentClients();
	return true;
}


std::chrono::milliseconds
Shard::timeToSleep(std::chrono::milliseconds limit) noexcept {
	using std::chrono::milliseconds;

	if (_hasEnded) {  // It only waits for threads
		return limit;
	}
	if (limit == milliseconds{0} || _isWoken || !_ready.empty() || _buffers->isRoomWanted()
		|| _handshakes.isPlaceFree()) {
		return milliseconds{0};
	}

	auto next = _clock.next();
	if (auto const look = _gate.nextLook()) {
		next = next ? std::min(*next, *look) : *look;
	}
	if (auto const look = _handshakes.nextLook(_now)) {
		next = next ? std::min(*next, *look) : *look;
	}
	if (AsksByItself && _levels.sessions > 0) {
		auto const look = _probes.next(_chunks.size());
		next = next ? std::min(*next, look) : look;
	}
	if (auto const expiry = _locks.nextExpiry()) {
		next = next ? std::min(*next, *expiry) : *expiry;
	}
	if (auto const expiry = _creations.nextExpiry()) {
		next = next ? std::min(*next, *expiry) : *expiry;
	}
	if (!next) {
		return limit;
	}

	// Not less than what is left, or it would look for nothing many times before
	auto const left = std::max(std::chrono::ceil<milliseconds>(*next - Clock::Source::now()), milliseconds{0});
	return limit < milliseconds{0} ? left : std::min(left, limit);
}


std::span<Event const>
Shard::sleep(std::chrono::milliseconds limit) noexcept {
	auto time = timeToSleep(limit);
	if (time.count() != 0) {
		// Sequentially consistent with wakeThread: either this finds what was done there, or that finds this asleep
		_isAsleep.store(true);
		if (!_tasks.empty() || (_isStopping && !_hasEnded)) {
			time = std::chrono::milliseconds{0};
		}
	}

	auto const events = _reactor->wait(time);
	_isAsleep.store(false);
	return events;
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
Shard::askSilentClients() noexcept {
	if (!AsksByItself || _levels.sessions == 0) {
		return;
	}

	_probes.advance(_now, _chunks.size(), [this](size_t index, bool isBeginning) {
		if (auto* const member = slotAt(static_cast<uint32>(index)).member.get()) {
			member->onProbeTurn(isBeginning);
		}
	});
}


//----------------------------------------------------------------------------------------------------------------------
// Other threads
//----------------------------------------------------------------------------------------------------------------------

void
Shard::wakeThread() noexcept {
	if (_isAsleep.exchange(false)) {
		_reactor->wake();
	}
}


void
Shard::post(Task& task) noexcept {
	_callerCount += 1;
	_tasks.push(task);
	wakeThread();
	_callerCount -= 1;
}


void
Shard::stop() noexcept {
	_callerCount += 1;
	_isStopping = true;
	wakeThread();
	_callerCount -= 1;
}


void
Shard::runTasks() noexcept {
	for (auto* task = _tasks.takeAll(); task != nullptr;) {
		auto& current = *std::exchange(task, task->next);
		current.run();
	}
}


void
Shard::runFileWork(std::unique_ptr<Job>&& job) noexcept {
	job->shard = this;
	job->kind = Job::Kind::File;
	if (job->timing.isMeasured) {
		job->timing.usedThread = true;
		job->timing.handedOver = RequestTiming::Clock::now();
	}
	_levels.fileWork.add();
	_jobCount += 1;
	_workers.files->execute(*job.release());
}


void
Shard::runSend(std::unique_ptr<Job>&& job) noexcept {
	job->shard = this;
	job->kind = Job::Kind::Send;
	_levels.sendWork.add();
	_jobCount += 1;
	_workers.sends->execute(*job.release());
}


#if defined(APSIO_WITH_TLS)

std::unique_ptr<TlsSealer>
Shard::takeSealer() noexcept {
	if (!_sealers.empty()) {
		auto sealer = mv(_sealers[_sealers.size() - 1]);
		_sealers.pop_back();
		return sealer;
	}

	auto maybeSealer = TlsSealer::make(*_buffers);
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
Shard::onJobDone(std::unique_ptr<Job>&& job) noexcept {
	_jobCount -= 1;
	job->isReturning = false;  // It can be handed to a thread again, to send the answer
	if (job->kind == Job::Kind::Send) {
		_levels.sendWork.remove();
		auto const sender = mv(job->sender);
		guarded(*sender, [&]() { sender->onThreadSent(mv(job)); });
		return;
	}

	_levels.fileWork.remove();
	auto* const session = job->session;
	// Tell watchers before confirming a write. Even a failed write can have changed the file
	if (auto const& written = job->work->written) {
		auto const isWithoutMemory = runsOutOfMemory([&]() {
			auto const own = ChangeFeed::OwnChanges{session ? session->changeFeed() : nullptr};
			_vfs.changed(*written, kasofs::ChangeKind::Content);
		});
		if (isWithoutMemory && session) {
			session->endWithoutMemory();
		}
	}

	auto const endedFor = std::exchange(job->endedFor, std::nullopt);
	if (job->session) {
		session->onJobDone(*job.release());
	} else {
		finishEnded(*job);
	}
	if (endedFor) {
		_creations.endWork(*endedFor);
	}
}


void
Shard::finishEnded(Job& job) noexcept {
	if (job.work && job.work->names) {
		runsOutOfMemory([&]() { job.work->names->finishEnded(); });
	}
}
