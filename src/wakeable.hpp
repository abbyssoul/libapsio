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
 * libapsio: something that has more to do
 *	@file		src/wakeable.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_WAKEABLE_HPP
#define APSIO_SRC_WAKEABLE_HPP


namespace apsio::impl {

/// Something that does its work later on, in turns.
struct Wakeable {
	/// There is something to do. This only takes note of it, so it can be called in the middle of anything, but only by
	/// the thread that does the work.
	virtual void wake() noexcept = 0;

protected:
	~Wakeable() = default;
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_WAKEABLE_HPP
