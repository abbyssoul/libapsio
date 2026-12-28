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
#include "clock.hpp"
#include "connection.hpp"
#include "handshakeGate.hpp"
#include "job.hpp"
#include "reactor.hpp"
#include "sendGate.hpp"
#include "shardMember.hpp"
#include "turnHost.hpp"

#include <solace/inplaceVector.hpp>

#include <asio/executor_work_guard.hpp>
#include <asio/io_context.hpp>

#include <array>
#include <memory>
#include <optional>
#include <vector>


namespace apsio::impl {

/**
 * Serves clients in turns. In each, it takes what threads have finished, receives once from each client that has sent
 * something, and lets each session go as far as it can. Nobody else calls sessions in the middle of anything. Listeners
 * and forwarded connections are members too, and have their turns in the same way.
 */
class Shard final
	: public TurnHost::Runner
	, public Reactor::Listener {
public:
	using TimePoint = Clock::TimePoint;

	/// Room for what is received at once, with what was kept before.
	static constexpr size_t TextSize = 96 * 1024;

	/// Handshakes that go on in one turn. A step of one can take a millisecond, and others wait meanwhile.
	static constexpr size_t MaxHandshakes = 8;

	/// Turns without looking at anything else of the IO context.
	static constexpr size_t MaxRounds = 4;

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

	Shard(asio::io_context& iocontext, TurnHost& host, BufferPool& buffers, SendGate& gate, Workers const& workers,
		  std::shared_ptr<Levels> levels, std::shared_ptr<ChangeHub> const& changes);
	~Shard();

	Shard(Shard const&) = delete;
	Shard& operator= (Shard const&) = delete;

	/// Prepare to wait for clients. @return An error if the system does not allow that.
	Result<void> open() noexcept;

	/// Give a member its turns from now on. @throws std::bad_alloc
	void add(std::shared_ptr<ShardMember> const& member);

	/// The member has ended. It is released, so somebody else has to keep it as long as it is used.
	void remove(ShardMember& member) noexcept;

	void markReady(ShardMember& member) noexcept;

	/// Have another thread do a job. If there is none, the job is destroyed. @return False then.
	bool runFileWork(std::unique_ptr<Job>&& job) noexcept;
	bool runSend(std::unique_ptr<Job>&& job) noexcept;

	/// Finish work of a session that has ended, or ends. Other clients may have to know of it.
	void finishEnded(Job& job) noexcept;

	bool hasThreadsForFiles() const noexcept { return static_cast<bool>(_workers.files); }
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

	/// Look at the time, outside of a turn.
	void updateTime() noexcept {
		if (!_isInTurn) {
			_now = Clock::Source::now();
		}
	}

	Solace::MutableMemoryView text() noexcept { return Solace::wrapMemory(_text); }
	Batch& batch() noexcept { return _batch; }
	Reactor& reactor() noexcept { return *_reactor; }
	Clock& clock() noexcept { return _clock; }
	BufferPool& buffers() noexcept { return _buffers; }
	SendGate& gate() noexcept { return _gate; }
	HandshakeGate& handshakes() noexcept { return _handshakes; }

	/// For the next request that is not answered at once, or nullptr.
	std::unique_ptr<Job>& spareJob() noexcept { return _spareJob; }

	void onTurn() override;
	void onEvents() override { onTurn(); }

private:
	struct Slot {
		std::shared_ptr<ShardMember>	member{};
		Solace::uint32					generation{0};
		Solace::uint32					nextFree{0};
	};

	/// Slots do not move, and their number grows with that of members.
	static constexpr size_t ChunkSize = 1024;
	using Chunk = std::array<Slot, ChunkSize>;

	static constexpr Solace::uint32 NoSlot = ~Solace::uint32{0};

	Slot& slotAt(Solace::uint32 index) noexcept { return (*_chunks[index / ChunkSize])[index % ChunkSize]; }

	/// The member that a handle is for, or nullptr if it has ended.
	ShardMember* find(Handle handle) noexcept;

	void round();
	bool run(asio::any_io_executor const& threads, std::unique_ptr<Job>&& job, LevelCounter& level) noexcept;
	void takeFinishedJobs();
	void onJobDone(std::unique_ptr<Job>&& job);
	void onEvent(Event const& event);
	void advanceReady();

	/// Decide when the next turn is.
	void settle() noexcept;

	asio::io_context&					_iocontext;
	TurnHost&							_host;
	BufferPool&							_buffers;
	SendGate&							_gate;
	Workers								_workers;
	std::shared_ptr<Levels>				_levels;
	std::weak_ptr<ChangeHub>			_changes;
	std::shared_ptr<Inbox>				_inbox;
	std::unique_ptr<Reactor>			_reactor{};
	Clock								_clock;
	HandshakeGate						_handshakes;
	TimePoint							_now;

	std::vector<std::unique_ptr<Chunk>>	_chunks{};
	Solace::uint32						_firstFree{NoSlot};
	size_t								_memberCount{0};
	IntrusiveList<ShardMember, ReadyMembers>	_ready{};

	size_t								_jobCount{0};  //!< Of those that threads have
	std::unique_ptr<Job>				_spareJob{};
#if defined(APSIO_WITH_TLS)
	/// Few are used at a time: there is no more than one for each thread that sends, and those that wait for a thread.
	static constexpr size_t MaxIdleSealers = 4;
	Solace::InplaceVector<std::unique_ptr<TlsSealer>, MaxIdleSealers>	_sealers{};
#endif
	size_t								_handshakeCount{0};  //!< In this turn
	bool								_isInTurn{false};

	/// Keeps the IO context running while threads have jobs, as there may be nothing else to wait for.
	std::optional<asio::executor_work_guard<asio::io_context::executor_type>>	_workGuard{};

	Batch								_batch{};
	Solace::byte						_text[TextSize];
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_SHARD_HPP
