/*
*  Copyright (C) 2020 Ivan Ryabov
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
#pragma once
#ifndef APSIO_AUTHFILE_HPP
#define APSIO_AUTHFILE_HPP

#include "apsio/server.hpp"

#include <solace/string.hpp>

#include <chrono>
#include <memory>  // std::unique_ptr

namespace apsio {

namespace impl {

/**
 * What the fid of a Tauth request stands for: an exchange, the claim it is about, and the limits it has to keep.
 * Offsets of reads and writes are not looked at: it is a stream, and clients count its bytes in different ways.
 */
struct AuthFile {
	using size_type = Auth::Exchange::size_type;
	using Clock = std::chrono::steady_clock;

	/// How much an exchange may take. When it takes more, it fails.
	struct Limits {
		size_type			maxData;  //!< Bytes, in both directions together
		Clock::time_point	expiresAt;  //!< When it must be complete. After that it stays valid.
	};

	AuthFile(Solace::String uname,
			 Solace::Optional<Solace::uint32> uid,
			 Solace::String resource,
			 std::unique_ptr<Auth::Exchange> exchange,
			 Limits limits) noexcept;

	/// The user, if the exchange is complete and the names are exactly those that it was begun for.
	Result<kasofs::User>
	authenticate(Solace::StringView uname, Solace::Optional<Solace::uint32> uid, Solace::StringView resource);

	/// Pass data to the exchange. After an error it has failed for good.
	Result<size_type>
	write(Solace::MemoryView data);

	/// Get data from the exchange. After an error it has failed for good.
	Result<size_type>
	read(Solace::MutableMemoryView dest);

	bool hasFailed() const noexcept { return !_exchange; }

	Solace::StringView uname() const noexcept { return _uname.view(); }
	Solace::StringView resource() const noexcept { return _resource.view(); }

private:
	/// End the exchange. The cause is for the log only: a client that tries to guess must not be helped.
	Error fail(Solace::StringLiteral cause);

	/// Check that the exchange goes on.
	Result<void> requireActive();

	Solace::String						_uname;
	Solace::String						_resource;
	Solace::Optional<Solace::uint32>	_uid;

	std::unique_ptr<Auth::Exchange>		_exchange;  //!< Nothing once it has failed
	Limits								_limits;
};


static_assert(std::is_move_constructible_v<AuthFile>);
static_assert(std::is_move_assignable_v<AuthFile>);


}  // namespace impl
}  // namespace apsio
#endif  // APSIO_AUTHFILE_HPP
