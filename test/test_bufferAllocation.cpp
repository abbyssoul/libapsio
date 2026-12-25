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
// Keep the replacement allocation functions in this executable alone.
#include "asyncServerSession.hpp"
#include "buffers.hpp"

#include <solace/utils.hpp>

#include <cstdlib>
#include <new>
#include <type_traits>


namespace {

thread_local bool failAllocation = false;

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

}  // anonymous namespace


void*
operator new (std::size_t size) {
	if (!failAllocation) {
		if (auto* memory = std::malloc(size ? size : 1)) {
			return memory;
		}
	}

	throw std::bad_alloc{};
}


void
operator delete (void* memory) noexcept {
	std::free(memory);
}


void
operator delete (void* memory, std::size_t) noexcept {
	std::free(memory);
}


int
main() {
	using apsio::impl::BufferPool;
	using apsio::impl::LentBuffer;

	for (auto const reply : {FileWork::Reply::Read, FileWork::Reply::Write, FileWork::Reply::FSync}) {
		if (!runsWithoutAllocation(reply, false) || !runsWithoutAllocation(reply, true)) {
			return EXIT_FAILURE;
		}
	}

	asio::io_context	  io;
	Solace::MemoryManager memory{BufferPool::SizeStep};

	failAllocation = true;
	BufferPool empty{io, memory};
	failAllocation = false;

	auto const pool = std::make_shared<BufferPool>(io, memory);
	struct Receiver final : BufferPool::Receiver {
		void onBuffer(apsio::Result<LentBuffer>&& result) override {
			if (!result) {
				if (result.getError() == Solace::makeError(Solace::GenericError::NOMEM, "buffer")) {
					++refused;
				}
			} else if (isFirst) {
				isFirst = false;
				held	= result.moveResult();
			} else {
				++served;
			}
		}

		LentBuffer held;
		bool	   isFirst{true};
		unsigned   refused{0};
		unsigned   served{0};
	};

	auto const receive = std::make_shared<Receiver>();
	pool->take(1, receive);

	// The only buffer is in use. Force the queue to grow even on implementations with inline storage.
	unsigned requests = 0;
	while (requests < 1024 && !receive->refused) {
		auto receiver  = receive;
		failAllocation = true;
		pool->take(1, Solace::mv(receiver));
		failAllocation = false;
		++requests;
	}
	if (receive->refused != 1 || receive->served != 0) {
		return EXIT_FAILURE;
	}

	// Retry with allocation restored. Every accepted request must still complete exactly once.
	pool->take(1, receive);
	receive->held.giveBack();
	io.run();

	return receive->refused == 1 && receive->served == requests && pool->lentCount() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
