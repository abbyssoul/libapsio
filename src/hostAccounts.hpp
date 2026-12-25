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
#ifndef APSIO_SRC_HOSTACCOUNTS_HPP
#define APSIO_SRC_HOSTACCOUNTS_HPP

#include "apsio/types.hpp"

#include <kasofs/permissions.hpp>

#include <solace/stringView.hpp>
#include <solace/types.hpp>

#include <chrono>


namespace apsio {
namespace impl {

/// Storage for the record of a user or group: big enough on common systems, and for a modest list of members.
using AccountRecord = char[1024];

/**
 * Find the account of this host that has the given name.
 * Windows identifies accounts by more than a number, so none is ever found there: who needs one is refused.
 * @return The account, GenericError::NOENT if there is none, or another error if that can not be told now.
 */
Result<kasofs::User>
findAccount(Solace::StringView name) noexcept;

/// Name of the host account with the given uid, or the uid as a decimal number. It is a view into the record.
Solace::StringView
userName(Solace::uint32 uid, AccountRecord& record) noexcept;

/// Name of the host group with the given gid, or the gid as a decimal number. It is a view into the record.
Solace::StringView
groupName(Solace::uint32 gid, AccountRecord& record) noexcept;


/**
 * The name that was looked up last. A lookup reads the database of the host, and files that are listed together mostly
 * have the same owner. An account can get another name, so it is looked up again after a while.
 */
struct RememberedName {
	using LookUp = Solace::StringView (*)(Solace::uint32, AccountRecord&) noexcept;
	using TimePoint = std::chrono::steady_clock::time_point;

	static constexpr std::chrono::seconds Lifetime{10};

	explicit RememberedName(LookUp lookUp) noexcept
		: _lookUp{lookUp}
	{}

	// The name can be a view into the record
	RememberedName(RememberedName const&) = delete;
	RememberedName& operator= (RememberedName const&) = delete;

	/// Name for the id. It stays valid until this is called again.
	Solace::StringView
	of(Solace::uint32 id, TimePoint now) noexcept;

private:
	LookUp				_lookUp;
	AccountRecord		_record{};
	Solace::StringView	_name{};
	Solace::uint32		_id{0};
	TimePoint			_validUntil{TimePoint::min()};
};


/// Names of the owners and groups of files.
struct OwnerNames {
	Solace::StringView
	user(Solace::uint32 uid) noexcept { return _user.of(uid, std::chrono::steady_clock::now()); }

	Solace::StringView
	group(Solace::uint32 gid) noexcept { return _group.of(gid, std::chrono::steady_clock::now()); }

private:
	RememberedName	_user{userName};
	RememberedName	_group{groupName};
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_HOSTACCOUNTS_HPP
