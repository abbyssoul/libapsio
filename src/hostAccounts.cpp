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
#include "hostAccounts.hpp"

#include <solace/posixErrorDomain.hpp>

#include <cerrno>
#include <charconv>  // std::to_chars
#include <cstring>  // memchr, memcpy

#ifndef _WIN32
#include <fcntl.h>
#include <grp.h>  // getgrgid_r
#include <pwd.h>  // getpwnam_r, getpwuid_r
#include <unistd.h>
#endif


using namespace Solace;
using namespace apsio::impl;


namespace /*anonymous*/ {

/// Write a numeric id as decimal into the buffer: the name of an id that has no account.
StringView
idAsName(uint32 id, AccountRecord& buffer) noexcept {
	auto const [end, ec] = std::to_chars(buffer, buffer + sizeof(buffer), id);

	return StringView{buffer, static_cast<StringView::size_type>(ec == std::errc{} ? end - buffer : 0)};
}

}  // anonymous namespace


StringView
RememberedName::of(uint32 id, TimePoint now) noexcept {
	if (id != _id || now >= _validUntil) {
		_name = _lookUp(id, _record);
		_id = id;
		_validUntil = now + Lifetime;
	}

	return _name;
}


#ifdef _WIN32

apsio::Result<kasofs::User>
apsio::impl::findAccount(StringView) noexcept {
	return makeError(GenericError::NOENT, "account");
}


StringView
apsio::impl::userName(uint32 uid, AccountRecord& record) noexcept {
	return idAsName(uid, record);
}


StringView
apsio::impl::groupName(uint32 gid, AccountRecord& record) noexcept {
	return idAsName(gid, record);
}

#else

namespace /*anonymous*/ {

/// Whether a lookup failed for a reason that passes. Systems report that there is no account by all kinds of errors.
bool
isTemporary(int error) noexcept {
	return error == EMFILE || error == ENFILE || error == ENOMEM || error == EINTR || error == EAGAIN || error == EIO;
}

}  // anonymous namespace


apsio::Result<kasofs::User>
apsio::impl::findAccount(StringView name) noexcept {
	char nameBuffer[256];
	char recordBuffer[4096];

	// A name must be looked up as it is given: one that is cut short could be the name of another user.
	auto const nameSize = name.size();
	if (nameSize == 0 || nameSize >= sizeof(nameBuffer) || memchr(name.data(), 0, nameSize)) {
		return makeError(GenericError::NOENT, "account");
	}

	memcpy(nameBuffer, name.data(), nameSize);
	nameBuffer[nameSize] = 0;

	passwd account;
	passwd* found = nullptr;
	auto const error = getpwnam_r(nameBuffer, &account, recordBuffer, sizeof(recordBuffer), &found);
	if (isTemporary(error)) {
		return Solace::makeSystemError(error, "account");
	}
	if (error != 0 || found != &account) {  // There is no such account, or its record is too big
		// Or one of several sources had no descriptor to look with, and the next one has replaced that error
		auto const descriptor = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
		if (descriptor < 0 && isTemporary(errno)) {
			return Solace::makeSystemError(errno, "account");
		}
		if (descriptor >= 0) {
			::close(descriptor);
		}
		return makeError(GenericError::NOENT, "account");
	}

	return Ok(kasofs::User{account.pw_uid, account.pw_gid});
}


StringView
apsio::impl::userName(uint32 uid, AccountRecord& record) noexcept {
	passwd account;
	passwd* found = nullptr;
	if (getpwuid_r(uid, &account, record, sizeof(record), &found) == 0 && found == &account) {
		return StringView{account.pw_name};
	}

	return idAsName(uid, record);
}


StringView
apsio::impl::groupName(uint32 gid, AccountRecord& record) noexcept {
	group account;
	group* found = nullptr;
	if (getgrgid_r(gid, &account, record, sizeof(record), &found) == 0 && found == &account) {
		return StringView{account.gr_name};
	}

	return idAsName(gid, record);
}

#endif  // _WIN32
