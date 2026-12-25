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
#include "asyncServerSession.hpp"
#include "buffers.hpp"
#include "failAllocation.hpp"
#include "sendGate.hpp"

#include <solace/utils.hpp>

#include <algorithm>
#include <cstdlib>
#include <memory>
#include <type_traits>
#include <vector>


namespace {

using apsio::impl::FileWork;

static_assert(!std::is_copy_constructible_v<FileWork>);
static_assert(!std::is_copy_assignable_v<FileWork>);
static_assert(std::is_nothrow_move_constructible_v<FileWork>);
static_assert(std::is_nothrow_move_assignable_v<FileWork>);

struct Content final : kasofs::SharedContent {
	kasofs::Result<size_type> read(size_type offset, Solace::MutableMemoryView dest) override {
		return Solace::Ok(size_type{offset == 7 ? dest.size() : 0});
	}

	kasofs::Result<size_type> write(size_type, Solace::MemoryView data) override {
		return Solace::Ok(size_type{data.size()});
	}

	kasofs::Result<void> sync() override { return Solace::Ok(); }
};

/// Isolate the operation itself from driver creation and Asio's executor queue.
bool
runsWithoutAllocation(FileWork::Reply reply, bool abandon) {
	auto	   content	= std::make_shared<Content>();
	auto const observer = std::weak_ptr{content};
	auto const pipes	= std::make_shared<apsio::impl::PipePool>();

	Solace::byte data[7]{};
	failAllocation = true;
	auto work	   = FileWork{.reply = reply, .content = Solace::mv(content), .offset = 7};
	if (reply == FileWork::Reply::Read) {
		work.dest  = Solace::wrapMemory(data);
		work.piped = pipes->take();
	} else if (reply == FileWork::Reply::Write) {
		work.data = Solace::wrapMemory(data);
	}
	auto slot = apsio::impl::RequestSlot{{}, {}};
	slot.work.emplace(Solace::mv(work));
	auto	   outcome	= Solace::mv(*slot.work).run(abandon);
	auto const released = observer.expired();
	slot.release();
	failAllocation = false;

	auto const expected = reply == FileWork::Reply::FSync ? 0U : 7U;

	return released && (abandon ? !outcome : outcome && *outcome == expected);
}

/// Notes that it was called. It keeps the buffer only if told to.
struct Receiver final : apsio::impl::BufferPool::Receiver {
	Receiver(std::size_t number, std::size_t& next) noexcept
		: _number{number}
		, _next{next} {}

	void onBuffer(apsio::Result<apsio::impl::LentBuffer>&& result) override {
		++calls;
		isInOrder = (_number == _next++);
		isServed  = result.isOk();
		if (isServed && keeps) {
			held = result.moveResult();
		}
	}

	apsio::impl::LentBuffer held{};
	unsigned				calls{0};
	bool					keeps{false};
	bool					isInOrder{false};
	bool					isServed{false};

private:
	std::size_t	 _number;
	std::size_t& _next;
};


/// Everyone who waits has to get an answer, once and in order, although nothing can be allocated from the first wait
/// on.
bool
servesWithoutAllocation(bool isWarm) {
	using apsio::impl::BufferPool;

	asio::io_context	  io;
	Solace::MemoryManager memory{BufferPool::SizeStep};
	auto const			  pool = std::make_shared<BufferPool>(io, memory);
	std::size_t			  next = 0;

	if (isWarm) {  // The pool has kept a buffer before, so it has space to do that again
		auto dropped = std::size_t{0};
		pool->take(1, std::make_shared<Receiver>(0, dropped));
	}

	std::vector<std::shared_ptr<Receiver>> receivers;
	for (std::size_t i = 0; i < 1000; ++i) {
		receivers.push_back(std::make_shared<Receiver>(i, next));
	}
	auto& owner = *receivers.front();
	owner.keeps = true;
	pool->take(1, receivers.front());

	failAllocation = true;
	for (std::size_t i = 1; i < receivers.size(); ++i) {
		pool->take(1, receivers[i]);
	}
	auto const isEarly = (next != 1);
	owner.held.giveBack();
	io.run();
	failAllocation = false;

	// Without space to keep the buffer it is freed, and there is no memory for another: then the answer is an error
	return !isEarly && pool->lentCount() == 0 && std::ranges::all_of(receivers, [&](auto const& receiver) noexcept {
		return receiver->calls == 1 && receiver->isInOrder && receiver.use_count() == 1 &&
			   (receiver->isServed || !isWarm);
	});
}


/// Sessions that wait are released one after the other, not by recursion, which could exhaust the stack.
bool
dropsLongQueue() {
	using apsio::impl::BufferPool;

	asio::io_context	  io;
	Solace::MemoryManager memory{BufferPool::SizeStep};
	auto				  pool	= std::make_shared<BufferPool>(io, memory);
	std::size_t			  next	= 0;
	auto const			  owner = std::make_shared<Receiver>(0, next);
	owner->keeps				= true;
	pool->take(1, owner);

	auto last = std::weak_ptr<Receiver>{};
	for (std::size_t i = 1; i <= 1000 * 1000; ++i) {
		auto receiver = std::make_shared<Receiver>(i, next);
		last		  = receiver;
		pool->take(1, Solace::mv(receiver));
	}

	auto const wasKept = !last.expired();
	pool.reset();
	return wasKept && last.expired() && next == 1;
}

struct Sender final : apsio::impl::SendGate::Sender {
	explicit Sender(apsio::impl::SendGate& gate) noexcept
		: _gate{gate} {}

	void onSendTurn() override {
		++turns;
		_gate.leave(*this);
	}

	bool hasArrived() noexcept override { return false; }

	unsigned turns{0};

private:
	apsio::impl::SendGate& _gate;
};


/// Everyone gets a turn to send, although nothing can be allocated from the first wait on, not even a timer.
bool
sendsWithoutAllocation() {
	using apsio::impl::SendGate;

	asio::io_context	 io;
	auto const			 gate = std::make_shared<SendGate>(io);
	std::vector<std::shared_ptr<Sender>> senders;
	for (std::size_t i = 0; i < 1000; ++i) {
		senders.push_back(std::make_shared<Sender>(*gate));
	}

	failAllocation = true;
	for (auto const& sender : senders) {
		gate->enter(sender);
	}
	gate->leave(*senders.front());
	io.run();
	failAllocation = false;

	auto const hasTurnFrom = senders.begin() + static_cast<std::ptrdiff_t>(SendGate::MaxTurns);
	return std::all_of(senders.begin(), hasTurnFrom, [](auto const& sender) { return sender->turns == 0; }) &&
		   std::all_of(hasTurnFrom, senders.end(), [](auto const& sender) {
			   return sender->turns == 1 && sender.use_count() == 1;
		   });
}

}  // anonymous namespace


int
main() {
	for (auto const reply : {FileWork::Reply::Read, FileWork::Reply::Write, FileWork::Reply::FSync}) {
		if (!runsWithoutAllocation(reply, false) || !runsWithoutAllocation(reply, true)) {
			return EXIT_FAILURE;
		}
	}

	auto const isPassed = servesWithoutAllocation(true) && servesWithoutAllocation(false) && dropsLongQueue() &&
						  sendsWithoutAllocation();

	return isPassed ? EXIT_SUCCESS : EXIT_FAILURE;
}
