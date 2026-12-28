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
 * libapsio: what to do if the system has no memory left
 *	@file		src/outOfMemory.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_OUTOFMEMORY_HPP
#define APSIO_SRC_OUTOFMEMORY_HPP

#include <new>  // std::bad_alloc
#include <stdexcept>  // std::length_error


namespace apsio::impl {

/**
 * Do something that may need memory. Nothing on the server's thread may let these exceptions pass: they would end the
 * server for all clients. Other exceptions are contract violations, and are not hidden.
 * @return True if there was not enough. Then it may have been left half done.
 */
template <typename Step>
bool
runsOutOfMemory(Step&& step) {
	try {
		step();
	} catch (std::bad_alloc const&) {
		return true;
	} catch (std::length_error const&) {  // A size that no container can have
		return true;
	}

	return false;
}

}  // namespace apsio::impl
#endif  // APSIO_SRC_OUTOFMEMORY_HPP
