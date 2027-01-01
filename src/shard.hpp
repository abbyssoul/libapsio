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
 * libapsio: all that one thread works for, and what they share
 *	@file		src/shard.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_SHARD_HPP
#define APSIO_SRC_SHARD_HPP

#include "apsio/server.hpp"

#include "buffers.hpp"
#include "changeFeed.hpp"
#include "clock.hpp"
#include "connection.hpp"
#include "creationLog.hpp"
#include "descriptorWatch.hpp"
#include "handshakeGate.hpp"
#include "hostAccounts.hpp"
#include "intrusiveList.hpp"
#include "job.hpp"
#include "keepAlive.hpp"
#include "levels.hpp"
#include "lockTable.hpp"
#include "outOfMemory.hpp"
#include "pipes.hpp"
#include "reactor.hpp"
#include "sendGate.hpp"
#include "shardMember.hpp"
#include "taskList.hpp"
#include "wakeable.hpp"

#include <solace/inplaceVector.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <span>
#include <vector>


namespace apsio::impl {

class ListenerBase;
class SessionBase;
struct AllSessions;


/**
 * Serves clients in turns. In each, it takes what threads have finished, receives once from each client that has sent
 * something, and lets each session go as far as it can. Nobody else calls sessions in the middle of anything. Listeners
 * and forwarded connections are members too, and have their turns in the same way.
 *
 * It is what a Server is made of. See there for functions that both have.
 */
class Shard final : public Wakeable {
public:
	using TimePoint = Clock::TimePoint;

	/// Room for what is received at once, with what was kept before.
	static constexpr size_t TextSize = 96 * 1024;

	/// Handshakes that go on in one turn. A step of one can take a millisecond, and others wait meanwhile.
	static constexpr size_t MaxHandshakes = 8;

	static constexpr std::chrono::milliseconds NoLimit{-1};

	/// Small answers to one client, which go out together.
	struct Batch {
		static constexpr size_t MaxReports = 64;

		/// The report of an answer, without the times until it was sent.
		struct Answered {
			RequestReport						report{};
			RequestTiming::Clock::time_point	arrived{};
			RequestTiming::Clock::time_point	ready{};
		};

		Solace::MemoryView view() const noexcept { return Solace::wrapMemory(memory).slice(0, size); }
		void clear() noexcept {
			size = 0;
			reports.clear();
		}

		ShardMember const*								owner{nullptr};  //!< A session can end another one meanwhile
		size_t											size{0};
		Solace::InplaceVector<Answered, MaxReports>		reports{};
		Solace::byte									memory[Connection::SendSize];
	};

	[[nodiscard]]
	static Result<std::unique_ptr<Shard>>
	make(kasofs::Vfs& vfs, Solace::MemoryManager& memManager, Workers workers, LogSink* log, MetricsSink* metrics);

	Shard(std::unique_ptr<Reactor>&& reactor, kasofs::Vfs& vfs, Solace::MemoryManager& memManager, Workers workers,
		  LogSink* log, MetricsSink* metrics);
	~Shard();

	Shard(Shard const&) = delete;
	Shard& operator= (Shard const&) = delete;

	Result<void> listen(Solace::DialString endpoint, Server::Config&& config);
	bool turn(std::chrono::milliseconds limit);
	void stop() noexcept;
	void post(Task& task) noexcept;
	Result<void> reloadCredentials();
	size_t shedClients(size_t count) noexcept;
	void refuseClients(bool isRefusing) noexcept { _refusesClients = isRefusing; }
	bool refusesClients() const noexcept { return _refusesClients; }
	size_t clientCount() const noexcept { return _levels.sessions; }
	ServerStats takeStats() noexcept;

	// What the server has, for its sessions:

	kasofs::Vfs& vfs() noexcept { return _vfs; }

	/// Byte-range locks that clients hold on the files served.
	LockTable& locks() noexcept { return _locks; }

	/// What clients have made, for those that lose their connection.
	CreationLog& creations() noexcept { return _creations; }

	/// What sessions need to tell their clients of changes that others make.
	ChangeHub& changes() noexcept { return _changes; }

	/// What sessions need to notice that files are ready that they wait for.
	WaitHub& waits() noexcept { return _waits; }

	Levels& levels() noexcept { return _levels; }

	/// Pipes that carry the content of files to clients without copying it.
	PipePool& pipes() noexcept { return *_pipes; }

	/// Cached names of users and groups.
	OwnerNames& ownerNames() noexcept { return _ownerNames; }

	/// The log of the application, or nullptr.
	LogSink* log() const noexcept { return _log; }

	/// Who wants numbers, or nullptr.
	MetricsSink* metrics() const noexcept { return _metrics; }

	/// All sessions, in the order in which they were made.
	IntrusiveList<SessionBase, AllSessions>& sessions() noexcept { return _sessions; }

	/// A session exists from now on, or has ended.
	void onSessionMade(SessionBase& session) noexcept;
	void onSessionEnded(SessionBase& session) noexcept;

	/// Give a member its turns from now on. @throws std::bad_alloc
	void add(std::shared_ptr<ShardMember> const& member);

	/// The member has ended. It is released, so somebody else has to keep it as long as it is used.
	void remove(ShardMember& member) noexcept;

	void markReady(ShardMember& member) noexcept;

	/// Have another thread do a job. There have to be some for that.
	void runFileWork(std::unique_ptr<Job>&& job) noexcept;
	void runSend(std::unique_ptr<Job>&& job) noexcept;

	/// The thread is done with it.
	void onJobDone(std::unique_ptr<Job>&& job) noexcept;

	/// Finish work of a session that has ended, or ends. Other clients may have to know of it.
	void finishEnded(Job& job) noexcept;

	bool hasThreadsForFiles() const noexcept { return _workers.files != nullptr; }
	bool hasThreadsToSend() const noexcept;

#if defined(APSIO_WITH_TLS)
	/// What a thread needs to encrypt, or nullptr if there is no memory. Give it back when that is done.
	std::unique_ptr<TlsSealer> takeSealer() noexcept;
	void giveBack(std::unique_ptr<TlsSealer>&& sealer) noexcept;
#endif

	/// Do something for a member that may need memory. Without it, a session ends, and not the server.
	template <typename Step>
	void
	guarded(ShardMember& member, Step&& step) {
		auto const keeper = member.shared_from_this();
		auto const isOuter = (_batch.owner == nullptr);
		if (isOuter) {
			_batch.owner = &member;
		}
		if (runsOutOfMemory(step)) {
			member.endWithoutMemory();
		}
		if (isOuter) {
			_batch.clear();
			_batch.owner = nullptr;
		}
	}

	/// When this turn has begun. The time is not looked at again for each session.
	TimePoint now() const noexcept { return _now; }

	Solace::MutableMemoryView text() noexcept { return Solace::wrapMemory(_text); }
	Batch& batch() noexcept { return _batch; }
	Reactor& reactor() noexcept { return *_reactor; }
	Clock& clock() noexcept { return _clock; }
	BufferPool& buffers() noexcept { return *_buffers; }
	SendGate& gate() noexcept { return _gate; }
	HandshakeGate& handshakes() noexcept { return _handshakes; }

	/// For the next request that is not answered at once, or nullptr.
	std::unique_ptr<Job>& spareJob() noexcept { return _spareJob; }

	void wake() noexcept override { _isWoken = true; }

private:
	struct Slot {
		std::shared_ptr<ShardMember>	member{};
		Solace::uint32					generation{0};
		Solace::uint32					nextFree{0};
	};

	/// Slots do not move, and their number grows with that of members.
	static constexpr size_t ChunkSize = ProbeSchedule::ChunkSize;
	using Chunk = std::array<Slot, ChunkSize>;

	static constexpr Solace::uint32 NoSlot = ~Solace::uint32{0};

	Slot& slotAt(Solace::uint32 index) noexcept { return (*_chunks[index / ChunkSize])[index % ChunkSize]; }

	/// The member that a handle is for, or nullptr if it has ended.
	ShardMember* find(Handle handle) noexcept;

	/// Wait for events, but not if there is something else to do.
	std::span<Event const> sleep(std::chrono::milliseconds limit) noexcept;

	/// How long to wait at most, until something has to be done without an event.
	std::chrono::milliseconds timeToSleep(std::chrono::milliseconds limit) noexcept;

	void wakeThread() noexcept;
	void runTasks() noexcept;
	void onEvent(Event const& event);
	void advanceReady();
	void askSilentClients() noexcept;

	/// End all sessions, and wait for the threads that work for them.
	void end() noexcept;

	std::unique_ptr<Reactor>			_reactor;
	kasofs::Vfs&						_vfs;
	Solace::MemoryManager&				_memManager;
	Workers								_workers;
	LogSink*							_log;
	MetricsSink*						_metrics;

	/// Memory that they have lent knows them by weak pointers.
	std::shared_ptr<PipePool>			_pipes{std::make_shared<PipePool>()};
	std::shared_ptr<BufferPool>			_buffers;
	LockTable							_locks;
	CreationLog							_creations{};
	ChangeHub							_changes;
	WaitHub								_waits;
	SendGate							_gate;
	OwnerNames							_ownerNames{};
	Levels								_levels{};
	Clock								_clock;
	HandshakeGate						_handshakes;
	ProbeSchedule						_probes;
	TimePoint							_now;

	std::vector<std::shared_ptr<ListenerBase>>	_listeners{};
	IntrusiveList<SessionBase, AllSessions>		_sessions{};

	std::vector<std::unique_ptr<Chunk>>	_chunks{};
	Solace::uint32						_firstFree{NoSlot};
	IntrusiveList<ShardMember, ReadyMembers>	_ready{};

	size_t								_jobCount{0};  //!< Of those that threads have
	std::unique_ptr<Job>				_spareJob{};
#if defined(APSIO_WITH_TLS)
	/// Few are used at a time: there is no more than one for each thread that sends, and those that wait for a thread.
	static constexpr size_t MaxIdleSealers = 4;
	Solace::InplaceVector<std::unique_ptr<TlsSealer>, MaxIdleSealers>	_sealers{};
#endif
	size_t								_handshakeCount{0};  //!< In this turn
	bool								_isWoken{false};  //!< Somebody has something to do in the next turn
	bool								_hasEnded{false};

	// Other threads use these:
	TaskList							_tasks{};
	std::atomic<bool>					_isAsleep{false};  //!< Or about to be: it has to be woken
	std::atomic<bool>					_isStopping{false};
	std::atomic<bool>					_refusesClients{false};
	std::atomic<size_t>					_callerCount{0};  //!< Threads that use this now, and must not find it gone

	Batch								_batch{};
	Solace::byte						_text[TextSize];
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_SHARD_HPP
