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
#include "buffers.hpp"

#include <solace/utils.hpp>

#include <cstdlib>
#include <new>


namespace {

thread_local bool failAllocation = false;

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

	asio::io_context	  io;
	Solace::MemoryManager memory{BufferPool::SizeStep};

	failAllocation = true;
	BufferPool empty{io, memory};
	failAllocation = false;

	auto const pool = std::make_shared<BufferPool>(io, memory);
	LentBuffer held;
	pool->take(1, [&held](apsio::Result<LentBuffer>&& result) { held = result.moveResult(); });

	// The only buffer is in use. Force the queue to grow even on implementations with inline storage.
	auto const			 noMemory = Solace::makeError(Solace::GenericError::NOMEM, "buffer");
	unsigned			 refused  = 0;
	unsigned			 served	  = 0;
	BufferPool::Receiver receive  = [&](apsio::Result<LentBuffer>&& result) {
		if (result) {
			++served;
		} else if (result.getError() == noMemory) {
			++refused;
		}
	};

	unsigned requests = 0;
	while (requests < 1024 && !refused) {
		auto receiver  = receive;
		failAllocation = true;
		pool->take(1, Solace::mv(receiver));
		failAllocation = false;
		++requests;
	}
	if (refused != 1 || served != 0) {
		return EXIT_FAILURE;
	}

	// Retry with allocation restored. Every accepted request must still complete exactly once.
	pool->take(1, receive);
	held.giveBack();
	io.run();

	return refused == 1 && served == requests && pool->lentCount() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
