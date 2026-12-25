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
 * libapsio Unit Test Suite: makes allocations fail.
 *	@file		test/failAllocation.hpp
 *
 * It replaces the allocation functions of the whole program. So include it in one source file of an executable that has
 * no other tests.
 ******************************************************************************/
#pragma once
#ifndef APSIO_TEST_FAILALLOCATION_HPP
#define APSIO_TEST_FAILALLOCATION_HPP

#include <cstdlib>
#include <new>


/// Whether allocations of this thread fail.
inline thread_local bool failAllocation = false;

/// If not zero, the allocation of this thread that fails: 1 is the next one.
inline thread_local unsigned long failingAllocation = 0;  // NOLINT(runtime/int): it only counts

/// Whether all allocations after that one fail too.
inline thread_local bool failsFromThereOn = false;


inline bool
isAllocationToFail() noexcept {
	if (failingAllocation > 0 && --failingAllocation == 0) {
		failAllocation = failsFromThereOn;
		return true;
	}

	return failAllocation;
}


[[gnu::noinline]] void*
operator new (std::size_t size) {
	if (!isAllocationToFail()) {
		if (auto* memory = std::malloc(size ? size : 1)) {
			return memory;
		}
	}

	throw std::bad_alloc{};
}


[[gnu::noinline]] void
operator delete (void* memory) noexcept {
	std::free(memory);
}


[[gnu::noinline]] void
operator delete (void* memory, std::size_t) noexcept {
	std::free(memory);
}


#if defined(APSIO_WRAPS_ALIGNED_ALLOC)
// Asio gets the memory for its handlers here. The linker directs the calls to this one.
extern "C" void* __real_aligned_alloc(std::size_t alignment, std::size_t size);
extern "C" void* __wrap_aligned_alloc(std::size_t alignment, std::size_t size);

void*
__wrap_aligned_alloc(std::size_t alignment, std::size_t size) {
	return isAllocationToFail() ? nullptr : __real_aligned_alloc(alignment, size);
}
#endif

#endif  // APSIO_TEST_FAILALLOCATION_HPP
