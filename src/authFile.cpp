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
#include "authFile.hpp"

#include <solace/posixErrorDomain.hpp>
#include <solace/output_utils.hpp>

#include <algorithm>  // std::min
#include <iostream>  // std::clog


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


AuthFile::AuthFile(String user, Optional<uint32> uid, String resource, std::unique_ptr<Auth::Exchange> exchange,
				   Limits limits) noexcept
	: _uname{mv(user)}
	, _resource{mv(resource)}
	, _uid{mv(uid)}
	, _exchange{mv(exchange)}
	, _limits{limits}
{
}


Error
AuthFile::fail(StringLiteral cause) {
	std::clog << "Authentication failed: " << cause << '\n';
	_exchange.reset();

	return makeError(GenericError::ACCES, "auth");
}


apsio::Result<void>
AuthFile::requireActive() {
	if (hasFailed()) {
		return makeError(GenericError::ACCES, "auth");
	}
	if (!_exchange->user() && Clock::now() >= _limits.expiresAt) {
		return fail("took too long");
	}

	return Ok();
}


apsio::Result<AuthFile::size_type>
AuthFile::write(MemoryView data) {
	if (auto active = requireActive(); !active) {
		return active.moveError();
	}
	if (data.size() > _limits.maxData) {
		return fail("too much data");
	}

	auto const written = _exchange->write(data);
	if (!written || *written > data.size()) {
		return fail("refused");
	}
	_limits.maxData -= *written;

	return Ok(size_type{*written});
}


apsio::Result<AuthFile::size_type>
AuthFile::read(MutableMemoryView dest) {
	if (auto active = requireActive(); !active) {
		return active.moveError();
	}

	auto const room = std::min(dest.size(), _limits.maxData);
	auto const bytesRead = _exchange->read(dest.slice(0, room));
	if (!bytesRead || *bytesRead > room) {
		return fail("refused");
	}
	_limits.maxData -= *bytesRead;

	return Ok(size_type{*bytesRead});
}


apsio::Result<kasofs::User>
AuthFile::authenticate(StringView uname, Optional<uint32> uid, StringView resource) {
	// The user and resource must be exactly what this file was created for. This is not a policy rule: the names are
	// the client's, so a "*" among them is no wildcard.
	if (!(_uname.view() == uname) || !(_resource.view() == resource) || _uid != uid) {
		return makeError(GenericError::ACCES, "authenticate");
	}
	if (auto active = requireActive(); !active) {
		return active.moveError();
	}

	auto const maybeUser = _exchange->user();
	if (!maybeUser) {
		return makeError(GenericError::ACCES, "authenticate");
	}

	return Ok(kasofs::User{*maybeUser});
}
