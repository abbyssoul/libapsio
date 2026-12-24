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

#include <kasofs/permissions.hpp>

#include <solace/optional.hpp>
#include <solace/stringView.hpp>
#include <solace/types.hpp>


namespace apsio {
namespace impl {

/// Storage for the record of a user or group: big enough on common systems, and for a modest list of members.
using AccountRecord = char[1024];

/**
 * Find the account of this host that has the given name.
 * Windows identifies accounts by more than a number, so none is ever found there: who needs one is refused.
 */
Solace::Optional<kasofs::User>
findAccount(Solace::StringView name) noexcept;

/// Name of the host account with the given uid, or the uid as a decimal number. It is a view into the record.
Solace::StringView
userName(Solace::uint32 uid, AccountRecord& record) noexcept;

/// Name of the host group with the given gid, or the gid as a decimal number. It is a view into the record.
Solace::StringView
groupName(Solace::uint32 gid, AccountRecord& record) noexcept;

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_HOSTACCOUNTS_HPP
