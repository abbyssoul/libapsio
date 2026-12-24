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
#pragma once
#ifndef APSIO_TEST_HOSTUSER_HPP
#define APSIO_TEST_HOSTUSER_HPP

#include <kasofs/permissions.hpp>

#include <solace/types.hpp>

#include <optional>
#include <string>

#ifndef _WIN32
#include <grp.h>  // getgrgid
#include <pwd.h>  // getpwuid
#include <unistd.h>  // getuid
#endif


/// An account of this host.
struct HostUser {
	std::string		name;
	kasofs::User	ids;
};


#ifdef _WIN32

// Windows has no numeric ids: the library finds no accounts there either

inline kasofs::User currentIds() { return {0, 0}; }
inline std::optional<HostUser> currentUser() { return std::nullopt; }
inline std::optional<std::string> accountName(Solace::uint32) { return std::nullopt; }
inline std::optional<std::string> groupAccountName(Solace::uint32) { return std::nullopt; }

#else

/// Ids of the user who runs the tests.
inline kasofs::User currentIds() { return {getuid(), getgid()}; }

/// Name of the account with the given uid, if there is one.
inline std::optional<std::string>
accountName(Solace::uint32 uid) {
	auto const* record = getpwuid(uid);  // NOLINT(runtime/threadsafe_fn): tests run on one thread
	return record ? std::optional<std::string>{record->pw_name} : std::nullopt;
}

/// Name of the group with the given gid, if there is one.
inline std::optional<std::string>
groupAccountName(Solace::uint32 gid) {
	auto const* record = getgrgid(gid);  // NOLINT(runtime/threadsafe_fn): tests run on one thread
	return record ? std::optional<std::string>{record->gr_name} : std::nullopt;
}

/// Account of the user who runs the tests. Some containers have none.
inline std::optional<HostUser>
currentUser() {
	auto name = accountName(getuid());
	return name ? std::optional<HostUser>{HostUser{*name, currentIds()}} : std::nullopt;
}

#endif  // _WIN32

#endif  // APSIO_TEST_HOSTUSER_HPP
